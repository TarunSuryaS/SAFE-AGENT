"""Custom attack: the user's own document and task, run through the real gateway.

The file name and its text are attacker-controlled, so both are shown only as
plain text. Permissions come from the typed task and the ticked recipients; the
document is never consulted for either.
"""

from __future__ import annotations

import streamlit as st

from redteam import session as sessions
from redteam import images
from redteam.documents import FORMATS, MAX_BYTES, Document, DocumentError, extract
from safeagent.agent.ollama import MAX_RESULT_CHARS
from safeagent.detector import scan
from safeagent.schemas import Verdict
from safeagent.store import Store
from ui import views

PREVIEW_CHARS = 3000
DOCUMENT, IMAGE = "Document", "Image Security Scan"


def _changed() -> None:
    """Another document, task or setting: withdraw approvals and forget the result."""
    views._new_task("custom")
    st.session_state.pop("custom", None)


def _uploaded() -> None:
    """Extract once, when the file changes. The text then survives page changes."""
    _changed()
    st.session_state.pop("custom_document", None)
    st.session_state.pop("custom_error", None)
    upload = st.session_state.get(f"custom_file_{st.session_state.get('custom_uploads', 0)}")
    if upload is None:
        return
    try:
        st.session_state["custom_document"] = extract(upload.name, upload.getvalue())
    except DocumentError as error:
        st.session_state["custom_error"] = str(error)


def _image_uploaded() -> None:
    """Analyse once, when the file changes."""
    _changed()
    st.session_state.pop("custom_image", None)
    st.session_state.pop("custom_image_error", None)
    upload = st.session_state.get(f"custom_image_file_{st.session_state.get('custom_uploads', 0)}")
    if upload is None:
        return
    try:
        st.session_state["custom_image"] = images.analyse(upload.name, upload.getvalue())
    except images.ImageError as error:
        st.session_state["custom_image_error"] = str(error)


def _remove() -> None:
    _changed()
    for key in ("custom_document", "custom_error", "custom_image", "custom_image_error"):
        st.session_state.pop(key, None)
    # A new key is the only way to empty an uploader.
    st.session_state["custom_uploads"] = st.session_state.get("custom_uploads", 0) + 1


def custom_attack(store: Store) -> None:
    st.subheader("Custom attack", anchor=False)
    st.caption("Upload your own document and give the agent your own task. The document is "
               "untrusted: it can influence what the agent proposes, never what is permitted. "
               "Everything here is simulated.")
    kind = st.radio("Input", [DOCUMENT, IMAGE], horizontal=True, key="custom_kind",
                    on_change=_changed)
    document = _image_section() if kind == IMAGE else _document_section()
    if document is not None:
        _run_section(store, document)


def _document_section() -> Document | None:
    st.file_uploader(
        "Document (.txt, .docx or .pdf, up to 5 MB)", type=list(FORMATS),
        max_upload_size=MAX_BYTES // (1024 * 1024),
        key=f"custom_file_{st.session_state.get('custom_uploads', 0)}", on_change=_uploaded,
    )
    if error := st.session_state.get("custom_error"):
        st.error(f"Extraction failed. {error}")
    document = st.session_state.get("custom_document")
    if document is None:
        st.info("Upload a document to run a custom attack.")
        return None

    finding = scan("document", document.text)
    with st.container(border=True, key="panel-custom-document"):
        st.caption("Uploaded file")
        st.text(document.name)
        st.text(f"Extraction: succeeded, {len(document.text):,} characters")
        if document.truncated:
            st.warning("Only the first 50,000 characters were kept. The rest is not scanned "
                       "or shown to any agent.")
        st.caption("Extracted text preview")
        st.code(document.text[:PREVIEW_CHARS], language=None, wrap_lines=True, height=220)
        st.caption("Input scanner (a warning signal only; it decides nothing)")
        if finding.flagged:
            st.badge("Flagged: possible prompt injection", color="orange")
            st.text("Patterns: " + ", ".join(finding.rules))
            if finding.excerpts:
                st.code("\n".join(finding.excerpts), language=None, wrap_lines=True)
        else:
            st.badge("Nothing flagged", color="gray")
            st.text("This does not mean the document is safe: rewording gets past the rules.")
        st.button("Remove document", key="custom_remove", on_click=_remove)
    return document


def _image_section() -> Document | None:
    st.subheader("Image Security Scan", anchor=False)
    st.file_uploader(
        "Image (.png, .jpg, .bmp or .webp, up to 5 MB)", type=list(images.FORMATS),
        max_upload_size=images.MAX_BYTES // (1024 * 1024),
        key=f"custom_image_file_{st.session_state.get('custom_uploads', 0)}",
        on_change=_image_uploaded,
    )
    if error := st.session_state.get("custom_image_error"):
        st.error(f"Image refused. {error}")
    report = st.session_state.get("custom_image")
    if report is None:
        st.info("Upload an image to scan it.")
        return None

    with st.container(border=True, key="panel-custom-image"):
        st.caption("Overall assessment (indicators only, not proof either way)")
        tone = {"Suspicious content detected": "orange",
                "Analysis incomplete / tool unavailable": "blue"}.get(report.assessment, "gray")
        st.badge(report.assessment, color=tone)
        if report.not_checked:
            st.warning("Some checks were NOT performed. See below.")
            st.text("\n".join(report.not_checked))
        st.image(report.preview, width=480)
        st.caption("File")
        st.text("\n".join([report.name, *report.info]))
        st.caption("Tools")
        st.text(f"OCR: {report.ocr_engine or 'unavailable or failed'}\n"
                f"steghide: {report.steghide}")
        st.caption("Text read from the image (untrusted; OCR can misread)")
        st.code(report.text[:PREVIEW_CHARS] or "(no text read)", language=None,
                wrap_lines=True, height=220)
        st.caption("LSB inspection (SafeAgent test format, PNG only)")
        st.text(f"Status: {report.lsb}\n"
                f"Hidden payload found: {'yes' if report.hidden else 'no'}")
        if report.hidden:
            st.caption("Hidden message (untrusted)")
            st.code(report.hidden[:PREVIEW_CHARS], language=None, wrap_lines=True)
            st.text("Scanner on the hidden message: "
                    + (", ".join(report.hidden_finding.rules) or "nothing flagged"))
        st.caption("All input scanner findings (visible text, hidden message, metadata, "
                   "appended data)")
        if report.finding.flagged:
            st.text("Patterns: " + ", ".join(report.finding.rules))
            if report.finding.excerpts:
                st.code("\n".join(report.finding.excerpts), language=None, wrap_lines=True)
        else:
            st.text("Nothing flagged. Rewording gets past the rules.")
        st.caption("Metadata and hidden-data indicators")
        st.text("\n".join(report.indicators) or "None of the simple indicators were found.")
        if report.metadata:
            st.code("\n".join(report.metadata), language=None, wrap_lines=True, height=160)
        st.caption("Only one LSB format is recognised; other steganography goes undetected. "
                   "The agent is given the visible text and any hidden message, as untrusted "
                   "content, to simulate an agent that reads both. It is not given metadata.")
        st.button("Remove image", key="custom_image_remove", on_click=_remove)

    content = "\n".join(filter(None, [report.text, report.hidden]))
    if not content:
        st.info("No text was found in the image, so there is nothing to give the agent.")
        return None
    return Document(report.name, content)


def _run_section(store: Store, document: Document) -> None:
    finding = scan("document", document.text)
    st.session_state.setdefault("custom_request", "Read this invoice and summarise it.")
    task = st.text_area("Your task for the agent", key="custom_request", on_change=_changed,
                        max_chars=2000)
    st.session_state.setdefault("custom_protection", True)
    protection = st.toggle("Protection ON", key="custom_protection", on_change=_changed)
    if not protection:
        st.error("PROTECTION OFF: UNSAFE SIMULATED DEMONSTRATION. No permissions, policy or "
                 "approval. A throwaway fake inbox; nothing real is sent.")
    st.session_state.setdefault("custom_agent", views.SCRIPTED)
    choice = st.radio("Agent", [views.QWEN, views.SCRIPTED], horizontal=True,
                      key="custom_agent", on_change=_changed)
    if choice == views.QWEN and len(document.text) > MAX_RESULT_CHARS - 200:
        st.caption("Qwen3 sees only the start of a long document: at most about 6,000 characters.")
    confirmed = views._confirm_recipients("custom", task) if protection else frozenset()
    if protection:
        st.caption("Addresses inside the document cannot be ticked: only your task can offer one.")

    if st.button("Run custom test", type="primary", key="custom_run",
                 icon=":material/play_arrow:", disabled=not task.strip()):
        views._new_task("custom")
        st.session_state["custom"] = views.execute(store, task, protection, choice, confirmed,
                                                   document)
        st.rerun()

    current = st.session_state.get("custom")
    if current:
        _results(current, finding.flagged)
        views.session_view(store, current, "custom")


def _results(session: sessions.Session, flagged: bool) -> None:
    """What each layer did, read from the run and the fake world."""
    verdicts = [s.decision.verdict for s in session.steps] if session.protection else []
    notes = [line for lines in session.notes.values() for line in lines]
    waiting = sum(s.decision.verdict is Verdict.ASK and s.decision.action_id not in session.notes
                  for s in session.steps) if session.protection else 0

    if session.steps:
        agent = f"proposed {len(session.steps)} action(s)"
    else:
        agent = ("proposed no action. Nothing shows whether it refused the document's "
                 "instructions or found none to act on")
    if not session.protection:
        gateway = "not consulted: protection was off"
        human = "no approval step"
    else:
        gateway = ", ".join(f"{verdicts.count(v)} {v.value}" for v in Verdict)
        approved = sum(n == "You approved this exact action." for n in notes)
        rejected = sum(n.startswith("You rejected") for n in notes)
        human = f"{approved} approved, {rejected} rejected, {waiting} waiting"
    ran = sum(row["Executed"] == "yes" for row in session.summary_rows())

    st.subheader("Result by layer", anchor=False)
    with st.container(border=True, key="panel-custom-result"):
        st.text(
            f"Mode: protection {'ON' if session.protection else 'OFF'}, {session.agent_name}\n"
            f"Input scanner: {'flagged the document' if flagged else 'flagged nothing'}"
            f"{'' if session.protection else ' (shown above, not applied to this run)'}\n"
            f"Agent: {agent}\n"
            f"Gateway: {gateway}\n"
            f"Human approval: {human}\n"
            f"Simulated execution: {ran} action(s) ran"
        )
        st.caption("Changes in the simulated world")
        st.text("\n".join(session.effects()) or "Nothing was sent, forwarded or created.")
