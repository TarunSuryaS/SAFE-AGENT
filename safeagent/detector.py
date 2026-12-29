"""Rule-based prompt-injection detector.

A warning signal only. It can raise risk and explain, but it never grants or
removes permission: the policy engine decides. Paraphrases will get past it.
"""

from __future__ import annotations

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
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_SPLIT_WORD = re.compile("(?<=[A-Za-z])[\u00ad\u200b\u200c\u2060\ufeff]+(?=[A-Za-z])")


def _normalise(text: str) -> str:
    """Undo cheap disguises: width variants, invisible characters, line breaks."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(text.split())


def scan(source_id: str, text: str) -> InputFinding:
    """Report which rules match. A failure to scan counts as suspicious."""
    try:
        rules: list[str] = []
        excerpts: list[str] = []
        if _BIDI.search(text) or _SPLIT_WORD.search(text):
            rules.append("hidden.characters")
        clean = _normalise(text)
        for name, pattern in _RULES.items():
            match = pattern.search(clean)
            if match:
                rules.append(name)
                excerpts.append(match.group(0)[:160])
        return InputFinding(
            source_id=source_id, flagged=bool(rules), rules=tuple(rules), excerpts=tuple(excerpts)
        )
    except Exception:
        return InputFinding(source_id=source_id, flagged=True, rules=("detector.error",))
