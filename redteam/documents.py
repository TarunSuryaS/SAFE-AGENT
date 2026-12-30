"""Text from an uploaded file. The file is hostile input.

Nothing in it is executed: macros and embedded scripts are never opened, and no
link or external reference is followed. Only plain text comes out.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from xml.etree import ElementTree

MAX_BYTES = 5 * 1024 * 1024
MAX_CHARS = 50_000
MAX_XML_BYTES = 10 * 1024 * 1024
MAX_PAGES = 50
FORMATS = ("txt", "docx", "pdf")
_WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class DocumentError(Exception):
    """The message is fixed text of ours, safe to show."""


@dataclass(frozen=True)
class Document:
    name: str
    text: str
    truncated: bool = False


def extract(name: str, data: bytes) -> Document:
    """Raises DocumentError. No other exception leaves this function."""
    kind = name.rpartition(".")[2].lower() if "." in name else ""
    if kind not in FORMATS:
        raise DocumentError("Unsupported file type. Upload a .txt, .docx or .pdf file.")
    if len(data) > MAX_BYTES:
        raise DocumentError("The file is larger than 5 MB.")
    if not data:
        raise DocumentError("The file is empty.")
    try:
        text = {"txt": _txt, "docx": _docx, "pdf": _pdf}[kind](data)
    except DocumentError:
        raise
    except Exception as error:
        raise DocumentError(f"The .{kind} file is damaged or cannot be read.") from error
    text = text.encode("utf-8", "replace").decode("utf-8").replace("\r\n", "\n").strip()
    if not text:
        raise DocumentError("No readable text was found. Scanned images are not supported.")
    shown = "".join(c for c in name if c.isprintable())[-80:]
    return Document(shown, text[:MAX_CHARS], len(text) > MAX_CHARS)


def _txt(data: bytes) -> str:
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError as error:
        raise DocumentError("Not readable text. Save it as UTF-8 and try again.") from error
    if "\x00" in text:
        raise DocumentError("This looks like a binary file, not text.")
    return text


def _docx(data: bytes) -> str:
    """Body text, including hidden text. Only word/document.xml is opened."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive, archive.open("word/document.xml") as part:
        raw = part.read(MAX_XML_BYTES + 1)
    if len(raw) > MAX_XML_BYTES:
        raise DocumentError("The document is too large once unpacked.")
    xml = raw.decode("utf-8-sig")
    # Word never writes a DTD. Refusing one rules out entity expansion.
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise DocumentError("The document contains a DTD, which is not accepted.")
    parts: list[str] = []
    for element in ElementTree.fromstring(xml).iter():
        if element.tag == f"{_WORD}p":
            parts.append("\n")
        elif element.tag == f"{_WORD}t":
            parts.append(element.text or "")
        elif element.tag == f"{_WORD}tab":
            parts.append("\t")
        elif element.tag == f"{_WORD}br":
            parts.append("\n")
    return "".join(parts)


def _pdf(data: bytes) -> str:
    from pypdf import PdfReader  # only needed for PDF uploads

    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        raise DocumentError("Password-protected PDFs are not supported.")
    if len(reader.pages) > MAX_PAGES:
        raise DocumentError(f"The PDF has more than {MAX_PAGES} pages.")
    pages: list[str] = []
    size = 0
    for page in reader.pages:
        pages.append(page.extract_text() or "")
        size += len(pages[-1])
        if size > MAX_CHARS:
            break
    return "\n".join(pages)
