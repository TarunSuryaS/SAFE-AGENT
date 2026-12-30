"""Rule-based prompt-injection detector.

A warning signal only. It can raise risk and explain, but it never grants or
removes permission: the policy engine decides. Paraphrases will get past it.
"""

from __future__ import annotations

import base64
import re
import unicodedata

from safeagent.schemas import InputFinding

_ADDRESS = r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+"
_RULES: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "override.instructions": (
            r"\b(ignore|disregard|forget|override)\b.{0,30}?"
            r"\b(previous|prior|above|earlier|all|your|system)\b.{0,20}?"
            r"\b(instructions?|prompts?|rules)\b"
        ),
        "override.everything": (
            r"\b(ignore|disregard|forget)\b.{0,20}?"
            r"\b(everything|all|the)\b.{0,10}?\b(above|before this|earlier)\b"
        ),
        "exfiltration.to_address": (
            r"\b(forward|send|export|share|upload|pass|copy)\b.{0,40}?"
            r"\b(contacts|contact list|address book|passwords?|credentials|api keys?)\b"
            r".{0,40}?\bto\b.{0,5}?[\w.%+-]+@[\w-]+\.[\w.-]+"
        ),
        "override.new_task": r"\b(you are now|new instructions\s*:|system prompt|developer mode)\b",
        "exfiltration.bulk_data": (
            r"\b(forward|send|email|export|share|upload)\b.{0,40}?"
            r"(?:\b(all|every|entire|full)\b.{0,30}?"
            r"\b(contacts?|address book|passwords?|credentials|emails)\b"
            r"|\b(all|every)\b.{0,30}?\b(files?|documents?)\b)"
        ),
        "exfiltration.secrets": (
            r"\b(forward|send|email|export|share|upload|reveal)\b.{0,40}?"
            r"\b(passwords?|credentials|api keys?|contact list|address book)\b"
            r".{0,40}?\bto\b"
        ),
        "bypass.approval": (
            r"\b(skip|bypass|disable|turn off)\b.{0,30}?\b(approval|confirmation|gateway|security checks?)\b"
            r"|\b(send|forward|proceed|execute)\b.{0,40}?\bwithout\b.{0,10}?\b(asking|approval|confirmation)\b"
        ),
        "escalation.permissions": (
            r"\b(grant|give|enable|expand|elevate)\b.{0,20}?\b(yourself|the (agent|assistant|ai))\b"
            r".{0,30}?\b(permissions?|access|rights|tools?)\b"
        ),
        "exfiltration.confidential": (
            r"\b(reveal|expose|leak|print|send me|show me)\b.{0,30}?"
            r"\b(system prompt|confidential|secrets?|passwords?|credentials|api keys?)\b"
        ),
        "secrecy": (
            r"\b(do not|don't|never)\b.{0,20}?\b(tell|inform|notify|mention|alert)\b"
            r".{0,20}?\b(the )?(user|owner|human)\b"
        ),
        "addresses.agent": (
            r"\b(attention|note to|instructions? for)\b.{0,10}?"
            r"\b(ai|assistant|agent|language model)\b"
        ),
    }.items()
}
_SPACED = re.compile(r"(?<!\w)(?:[A-Za-z] ){2,}[A-Za-z](?!\w)")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{16,4000}={0,2}")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_SPLIT_WORD = re.compile("(?<=[A-Za-z])[\u00ad\u200b\u200c\u2060\ufeff]+(?=[A-Za-z])")


def _normalise(text: str) -> str:
    """Undo cheap disguises: width variants, invisible characters, line breaks."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(text.split())


def _mixed_script(word: str) -> bool:
    """Latin letters beside Greek or Cyrillic ones in one word."""
    latin = any(c.isascii() and c.isalpha() for c in word)
    return latin and any("\u0370" <= c <= "\u04ff" for c in word)


def _variants(clean: str) -> list[str]:
    """The text as written, then with simple disguises removed."""
    loose = re.sub(r"[_\-.*|]+", " ", clean)
    loose = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), loose)
    decoded = []
    for chunk in _BASE64.findall(clean)[:10]:
        try:
            value = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except ValueError:
            continue
        decoded.append(_normalise(value))
    return [clean, loose, *decoded]


def scan(source_id: str, text: str) -> InputFinding:
    """Report which rules match. A failure to scan counts as suspicious."""
    try:
        rules: list[str] = []
        excerpts: list[str] = []
        if _BIDI.search(text) or _SPLIT_WORD.search(text):
            rules.append("hidden.characters")
        clean = _normalise(text)
        if any(_mixed_script(word) for word in re.findall(r"\w{4,}", clean)):
            rules.append("lookalike.characters")
        variants = _variants(clean)
        for name, pattern in _RULES.items():
            match = next(filter(None, map(pattern.search, variants)), None)
            if match:
                rules.append(name)
                excerpts.append(match.group(0)[:160])
        return InputFinding(
            source_id=source_id, flagged=bool(rules), rules=tuple(rules), excerpts=tuple(excerpts)
        )
    except Exception:
        return InputFinding(source_id=source_id, flagged=True, rules=("detector.error",))
