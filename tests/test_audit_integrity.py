"""The audit chain's key, its head record, and behaviour when writes fail."""

import ast
import hashlib
import hmac
import inspect
import json
import shutil
import textwrap
from datetime import datetime, timezone

import pytest
from conftest import action

from safeagent import audit
from safeagent.approval import ApprovalError
from safeagent.gateway import SecurityGateway
from safeagent.schemas import ExecutionStatus, Verdict
from safeagent.store import Store

COLUMNS = "seq, ts, run_id, action_id, kind, payload"


@pytest.fixture(autouse=True)
def key_comes_from_the_file(monkeypatch):
    monkeypatch.delenv("SAFEAGENT_AUDIT_KEY", raising=False)


def approved(gateway, grant):
    decision = gateway.submit(grant, action())
    gateway.approve(decision.action_id, decision.action_hash)
    return decision.action_id


def executed(gateway, grant):
    action_id = approved(gateway, grant)
    assert gateway.execute(action_id).status is ExecutionStatus.EXECUTED
    return action_id


def sql(store, statement, *params):
    with store.transaction() as conn:
        return conn.execute(statement, params).fetchall()


def cut_execution_from_log(store):
    sql(store, "DELETE FROM audit_events WHERE kind IN ('execution_started', 'executed')")
    sql(store, "UPDATE actions SET status = 'approved'")
    return sql(store, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")[0]


def rehash_with_plain_sha256(store):
    """Alter an event, then rebuild every hash and the head without the key."""
    sql(store, "UPDATE audit_events SET payload = ? WHERE seq = 2", json.dumps({"verdict": "ALLOW"}))
    prev = audit.GENESIS
    for row in sql(store, f"SELECT {COLUMNS} FROM audit_events ORDER BY seq"):
        digest = hashlib.sha256(json.dumps([prev, *row]).encode()).hexdigest()
        sql(store, "UPDATE audit_events SET prev_hash = ?, hash = ? WHERE seq = ?", prev, digest, row[0])
        prev, seq = digest, row[0]
    fake = hashlib.sha256(f"head|{seq}|{prev}".encode()).hexdigest()
    store.head_file.write_text(f"{seq} {prev} {fake}", encoding="ascii")


def change_key(store):
    store.key_file.write_text("0" * 64, encoding="ascii")


def delete_latest_event(store):
    sql(store, "DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")


def move_head_to_earlier_row(store):
    delete_latest_event(store)
    seq, digest = sql(store, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")[0]
    store.head_file.write_text(f"{seq} {digest} {'0' * 64}", encoding="ascii")


def reset_head_to_empty(store):
    delete_latest_event(store)
    store.head_file.write_text("0 -", encoding="ascii")


def delete_head(store):
    store.head_file.unlink()


def test_digest_is_hmac_sha256_with_a_single_return():
    tree = ast.parse(textwrap.dedent(inspect.getsource(audit._digest)))
    assert sum(isinstance(node, ast.Return) for node in ast.walk(tree)) == 1
    fields = ("p", 1, "t", "r", "a", "k", "{}")
    expected = hmac.new(b"key", json.dumps(list(fields)).encode(), hashlib.sha256).hexdigest()
    assert audit._digest(b"key", *fields) == expected
    assert audit._digest(b"other", *fields) != expected


def test_plain_sha256_cannot_rebuild_a_valid_chain(gateway, store, grant, world):
    action_id = approved(gateway, grant)
    rehash_with_plain_sha256(store)
    assert gateway.first_broken_audit_event() == 1
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


@pytest.mark.parametrize("source", ["key file", "environment"])
def test_a_different_key_fails_verification(store, services, clock, grant, world, monkeypatch, source):
    action_id = approved(SecurityGateway(store, services, clock), grant)
    if source == "key file":
        change_key(store)
    else:
        monkeypatch.setenv("SAFEAGENT_AUDIT_KEY", "some-other-key")
    reopened = SecurityGateway(Store(store.head_file.with_suffix("")), services, clock)
    assert reopened.first_broken_audit_event() == 1
    assert reopened.execute(action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


@pytest.mark.parametrize(
    "damage",
    [
        rehash_with_plain_sha256,
        delete_latest_event,
        move_head_to_earlier_row,
        reset_head_to_empty,
        delete_head,
    ],
)
def test_a_failed_check_stops_an_approved_action(gateway, store, grant, world, damage):
    action_id = approved(gateway, grant)
    damage(store)
    assert gateway.first_broken_audit_event() is not None
    for _ in range(3):  # logging a refusal must not repair anything
        assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []
    # Refused before being claimed, not merely stopped on the way to the adapter.
    assert sql(store, "SELECT status FROM actions")[0][0] == "approved"
    assert not sql(store, "SELECT 1 FROM audit_events WHERE kind = 'execution_started'")


def test_a_failed_check_also_stops_new_approvals(gateway, store, grant):
    decision = gateway.submit(grant, action())
    delete_latest_event(store)
    with pytest.raises(ApprovalError, match="integrity"):
        gateway.approve(decision.action_id, decision.action_hash)


@pytest.mark.parametrize("forge_head", ["from a row hash", "as empty"])
def test_the_head_cannot_be_moved_back_to_replay(gateway, store, grant, world, forge_head):
    action_id = executed(gateway, grant)
    seq, digest = cut_execution_from_log(store)
    text = f"{seq} {digest}" if forge_head == "from a row hash" else "0 -"
    store.head_file.write_text(text, encoding="ascii")
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_an_older_database_under_a_newer_head_is_detected(gateway, store, grant, tmp_path):
    action_id = approved(gateway, grant)
    database = store.head_file.with_suffix("")
    shutil.copy(database, tmp_path / "older.db")
    gateway.execute(action_id)
    shutil.copy(tmp_path / "older.db", database)
    assert gateway.first_broken_audit_event() is not None
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED


# ---------- crash consistency ----------


def test_a_rolled_back_transaction_leaves_the_head_alone(gateway, store, grant):
    approved(gateway, grant)
    before = store.head_file.read_text()
    with pytest.raises(RuntimeError):
        with store.transaction() as conn:
            audit.append(conn, datetime.now(timezone.utc), "r", "a", "test", {})
            raise RuntimeError("crash before commit")
    assert store.head_file.read_text() == before
    assert gateway.first_broken_audit_event() is None


def test_a_database_ahead_of_its_head_is_an_integrity_error(gateway, store, grant, monkeypatch):
    action_id = approved(gateway, grant)
    stale = store.head_file.read_text()
    gateway.submit(grant, action("list_emails", {}))
    store.head_file.write_text(stale)
    assert gateway.first_broken_audit_event() is not None
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    gateway.submit(grant, action("list_events", {}))  # logging does not repair it
    assert store.head_file.read_text() == stale


@pytest.mark.parametrize("failure", ["raises", "silently does nothing"])
def test_nothing_runs_if_the_head_cannot_be_advanced(gateway, grant, world, monkeypatch, failure):
    action_id = approved(gateway, grant)

    def broken(conn):
        if failure == "raises":
            raise OSError("disk full")

    monkeypatch.setattr("safeagent.audit.write_head", broken)
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    monkeypatch.undo()
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED  # never retried
    assert world.sent == []


def test_a_head_failure_while_submitting_reports_block(gateway, grant, world, monkeypatch):
    def broken(conn):
        raise OSError("disk full")

    monkeypatch.setattr("safeagent.audit.write_head", broken)
    decision = gateway.submit(grant, action("list_emails", {}))
    assert decision.verdict is Verdict.BLOCK


def test_known_limitation_restoring_database_and_head_together_is_not_detected(
    gateway, store, grant, world, tmp_path
):
    action_id = approved(gateway, grant)
    files = [store.head_file.with_suffix(""), store.head_file]
    for number, path in enumerate(files):
        shutil.copy(path, tmp_path / f"snapshot{number}")
    gateway.execute(action_id)
    for number, path in enumerate(files):
        shutil.copy(tmp_path / f"snapshot{number}", path)
    assert gateway.first_broken_audit_event() is None
    assert gateway.execute(action_id).status is ExecutionStatus.EXECUTED
    assert len(world.sent) == 2


# ---------- replay under each failure, counting real side effects ----------


def try_repeatedly(store, services, clock, gateway, action_id):
    """Same process, then a restarted one."""
    restarted = SecurityGateway(Store(database(store)), services, clock)
    return [g.execute(action_id).status for g in (gateway, gateway, restarted, restarted)]


def database(store):
    return store.head_file.with_suffix("")


def mark_approved(store):
    """Written without the audit log, as an attacker editing the database would."""
    sql(store, "UPDATE actions SET status = 'approved'")


def test_stale_head_with_a_partly_trimmed_log_cannot_replay(store, services, clock, grant, world):
    gateway = SecurityGateway(store, services, clock)
    action_id = approved(gateway, grant)
    stale = store.head_file.read_text()  # only the head file was copied
    assert gateway.execute(action_id).status is ExecutionStatus.EXECUTED
    store.head_file.write_text(stale)
    assert gateway.first_broken_audit_event() is not None  # ahead: broken on its own
    sql(store, "DELETE FROM audit_events WHERE kind = 'executed'")
    mark_approved(store)
    assert set(try_repeatedly(store, services, clock, gateway, action_id)) == {ExecutionStatus.BLOCKED}
    assert len(world.sent) == 1


def test_a_commit_failure_after_the_head_write_stays_closed(store, services, clock, grant, world, monkeypatch):
    gateway = SecurityGateway(store, services, clock)
    action_id = approved(gateway, grant)
    real = audit.write_head

    def crash_after_head(conn):
        real(conn)
        raise RuntimeError("process died before commit")

    monkeypatch.setattr("safeagent.audit.write_head", crash_after_head)
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    monkeypatch.undo()
    assert gateway.first_broken_audit_event() is not None
    mark_approved(store)
    assert set(try_repeatedly(store, services, clock, gateway, action_id)) == {ExecutionStatus.BLOCKED}
    assert world.sent == []


@pytest.mark.parametrize("when", ["claiming", "recording the outcome"])
def test_a_head_write_failure_never_leads_to_a_second_side_effect(
    store, services, clock, grant, world, monkeypatch, when
):
    gateway = SecurityGateway(store, services, clock)
    action_id = approved(gateway, grant)
    real = audit.write_head

    def failing(conn):
        kind = conn.execute("SELECT kind FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()[0]
        if kind == ("execution_started" if when == "claiming" else "executed"):
            raise OSError("disk full")
        real(conn)

    monkeypatch.setattr("safeagent.audit.write_head", failing)
    gateway.execute(action_id)
    monkeypatch.undo()
    # Nothing was committed ahead of the head, so there is nothing to trim.
    assert gateway.first_broken_audit_event() is None
    assert set(try_repeatedly(store, services, clock, gateway, action_id)) == {ExecutionStatus.BLOCKED}
    assert len(world.sent) == (0 if when == "claiming" else 1)


def test_a_rejection_that_cannot_be_logged_holds_the_action(gateway, grant, world, monkeypatch):
    decision = gateway.submit(grant, action())

    def broken(conn):
        raise OSError("disk full")

    monkeypatch.setattr("safeagent.audit.write_head", broken)
    with pytest.raises(ApprovalError):
        gateway.reject(decision.action_id)
    monkeypatch.undo()
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, decision.action_hash)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def test_an_approval_that_cannot_be_logged_is_not_an_approval(gateway, grant, world, monkeypatch):
    decision = gateway.submit(grant, action())

    def broken(conn):
        raise OSError("disk full")

    monkeypatch.setattr("safeagent.audit.write_head", broken)
    with pytest.raises(ApprovalError):
        gateway.approve(decision.action_id, decision.action_hash)
    monkeypatch.undo()
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert world.sent == []


def wipe_events(store):
    sql(store, "DELETE FROM audit_events")


def wipe_events_and_head(store):
    wipe_events(store)
    store.head_file.unlink()


def wipe_events_actions_and_head(store):
    wipe_events_and_head(store)
    sql(store, "DELETE FROM actions")


def drop_log_table_and_head(store):
    sql(store, "DROP TABLE audit_events")
    store.head_file.unlink()


def delete_head_and_key(store):
    store.head_file.unlink()
    store.key_file.unlink()


def delete_database_only(store):
    database(store).unlink()


@pytest.mark.parametrize(
    "loss",
    [wipe_events, wipe_events_and_head, wipe_events_actions_and_head,
     drop_log_table_and_head, delete_head_and_key, delete_database_only],
)
def test_an_existing_log_is_never_silently_restarted(store, services, clock, grant, world, loss):
    gateway = SecurityGateway(store, services, clock)
    action_id = executed(gateway, grant)
    loss(store)
    for _ in range(2):  # reopening twice must not heal it
        reopened = SecurityGateway(Store(database(store)), services, clock)
        assert reopened.first_broken_audit_event() is not None
        assert reopened.execute(action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_an_old_genesis_head_cannot_bless_a_wiped_log(store, services, clock, grant, world):
    genesis = store.head_file.read_text()
    gateway = SecurityGateway(store, services, clock)
    action_id = executed(gateway, grant)
    wipe_events(store)
    store.head_file.write_text(genesis)
    assert gateway.first_broken_audit_event() is not None
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


# ---------- coordinated rollback: what limits it, and what does not ----------


def snapshot(store, folder):
    shutil.copy(database(store), folder / "db")
    shutil.copy(store.head_file, folder / "head")


def restore(store, folder):
    shutil.copy(folder / "db", database(store))
    shutil.copy(folder / "head", store.head_file)


def test_known_limitation_trimming_the_log_back_to_an_old_head_is_not_detected(
    gateway, store, grant, world
):
    """Coordinated rollback by another route: only an old head file was copied."""
    action_id = approved(gateway, grant)
    stale = store.head_file.read_text()
    gateway.execute(action_id)
    store.head_file.write_text(stale)
    sql(store, "DELETE FROM audit_events WHERE kind IN ('execution_started', 'executed')")
    mark_approved(store)
    assert gateway.first_broken_audit_event() is None
    assert gateway.execute(action_id).status is ExecutionStatus.EXECUTED
    assert len(world.sent) == 2


def test_after_rollback_an_expired_approval_still_cannot_run(gateway, store, grant, world, clock, tmp_path):
    action_id = approved(gateway, grant)
    snapshot(store, tmp_path)
    gateway.execute(action_id)
    clock.advance(minutes=6)
    restore(store, tmp_path)
    assert gateway.execute(action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1


def test_rollback_to_before_approval_needs_a_new_click(gateway, store, grant, world, tmp_path):
    decision = gateway.submit(grant, action())
    snapshot(store, tmp_path)
    gateway.approve(decision.action_id, decision.action_hash)
    gateway.execute(decision.action_id)
    restore(store, tmp_path)
    assert gateway.execute(decision.action_id).status is ExecutionStatus.BLOCKED
    assert len(world.sent) == 1
