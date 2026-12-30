"""Lightweight checks on an uploaded image. The file is hostile input.

Nothing in it is executed or extracted to disk. OCR reads a re-encoded copy of
the pixels, so metadata and appended bytes never reach the OCR engine. These are
simple indicators: hidden data can be present while every check here is quiet.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import warnings
from dataclasses import dataclass
from pathlib import Path

from PIL import ExifTags, Image

from safeagent.detector import scan
from safeagent.schemas import InputFinding

MAX_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 20_000_000
MAX_CHARS = 50_000
MAX_METADATA_CHARS = 4000
OCR_TIMEOUT = 30
STEGHIDE_TIMEOUT = 10
LSB_MAGIC = b"SAFESTEG1"
MAX_HIDDEN_BYTES = MAX_CHARS
FORMATS = ("png", "jpg", "jpeg", "bmp", "webp")
_PILLOW = {"png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "bmp": "BMP", "webp": "WEBP"}

# Built into Windows, offline. The image path arrives in an environment variable,
# never inside the script text. Single quotes only, so it passes as one argument.
_WINDOWS_OCR = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
$null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
  $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Wait-Op($op, $type) {
  $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $task.Wait(); $task.Result }
$file = Wait-Op ([Windows.Storage.StorageFile]::GetFileFromPathAsync($env:SAFEAGENT_OCR_IMAGE)) ([Windows.Storage.StorageFile])
$stream = Wait-Op ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Wait-Op ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Wait-Op ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) { exit 2 }
$result = Wait-Op ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$result.Lines | ForEach-Object { $_.Text }
$stream.Dispose()
"""


class ImageError(Exception):
    """The message is fixed text of ours, safe to show."""


class OcrError(Exception):
    """The message is fixed text of ours, safe to show."""


@dataclass(frozen=True)
class ImageReport:
    name: str
    info: tuple[str, ...]
    preview: bytes  # our own PNG of the pixels, not the uploaded file
    text: str  # OCR result; untrusted
    ocr_engine: str | None
    steghide: str
    metadata: tuple[str, ...]  # attacker-controlled
    indicators: tuple[str, ...]
    not_checked: tuple[str, ...]
    finding: InputFinding
    lsb: str  # what the LSB inspection concluded, in our own words
    hidden: str  # extracted hidden message; untrusted
    hidden_finding: InputFinding

    @property
    def assessment(self) -> str:
        if self.finding.flagged or self.indicators:
            return "Suspicious content detected"
        if self.not_checked:
            return "Analysis incomplete / tool unavailable"
        if self.hidden:
            return "Hidden text found; no rule flagged it"
        return "No suspicious indicators found"


def _tesseract() -> str | None:
    found = shutil.which("tesseract")
    usual = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Tesseract-OCR/tesseract.exe"
    return found or (str(usual) if usual.is_file() else None)


def ocr_engine() -> str | None:
    if _tesseract():
        return "Tesseract"
    if sys.platform == "win32" and shutil.which("powershell"):
        return "Windows OCR"
    return None


def read_text(png: bytes) -> str:
    """Raises OcrError. The only file written is our own PNG, deleted afterwards."""
    engine = ocr_engine()
    if engine is None:
        raise OcrError("No OCR engine is available.")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "image.png"
        path.write_bytes(png)
        if engine == "Tesseract":
            command, env = [_tesseract(), str(path), "stdout"], None
        else:
            command = ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_OCR]
            env = {**os.environ, "SAFEAGENT_OCR_IMAGE": str(path)}
        try:
            done = subprocess.run(command, env=env, capture_output=True, timeout=OCR_TIMEOUT,
                                  stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise OcrError(f"{engine} did not run or timed out.") from error
    if done.returncode != 0:
        raise OcrError(f"{engine} failed on this image.")
    return done.stdout.decode("utf-8-sig", "replace").replace("\r\n", "\n").strip()[:MAX_CHARS]


def check_steghide(data: bytes, kind: str) -> tuple[str, bool, bool]:
    """(what was done, hidden data found, check missing). `info` writes nothing."""
    if kind not in ("JPEG", "BMP"):
        return f"steghide does not support {kind} files", False, False
    tool = shutil.which("steghide")
    if tool is None:
        return "steghide is not installed: not checked", False, True
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / f"image.{'jpg' if kind == 'JPEG' else 'bmp'}"
        path.write_bytes(data)
        try:
            done = subprocess.run([tool, "info", str(path), "-p", ""], capture_output=True,
                                  timeout=STEGHIDE_TIMEOUT, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return "steghide did not run or timed out: not checked", False, True
    if b"embedded file" in done.stdout + done.stderr:
        return "steghide found data embedded with an empty passphrase (not extracted)", True, False
    return ("steghide found nothing with an empty passphrase. Data protected by a passphrase, "
            "or hidden by other tools, is not detected"), False, False


class LsbError(Exception):
    """A payload header is present but cannot be used. Fixed text of ours."""


def _lsb_bytes(channels: bytes, start: int, count: int) -> bytes:
    """Bytes built from the lowest bit of each channel value, most significant first."""
    out = bytearray()
    for index in range(start, start + count):
        value = 0
        for channel in channels[index * 8:index * 8 + 8]:
            value = value << 1 | channel & 1
        out.append(value)
    return bytes(out)


def extract_lsb(pixels: Image.Image) -> str | None:
    """The message in SafeAgent's test format, or None if there is no header.

    Format: "SAFESTEG1", a 4-byte big-endian length, then UTF-8 text, in the low
    bits of R, G, B in pixel order. The result is only ever text.
    """
    channels = pixels.tobytes()
    header = len(LSB_MAGIC) + 4
    capacity = len(channels) // 8
    if capacity < header or _lsb_bytes(channels, 0, len(LSB_MAGIC)) != LSB_MAGIC:
        return None
    length = int.from_bytes(_lsb_bytes(channels, len(LSB_MAGIC), 4), "big")
    if length > capacity - header:
        raise LsbError("the stated length is larger than the image can hold")
    if not 0 < length <= MAX_HIDDEN_BYTES:
        raise LsbError("the payload is empty or larger than 50,000 bytes")
    try:
        return _lsb_bytes(channels, header, length).decode("utf-8")
    except UnicodeDecodeError as error:
        raise LsbError("the payload is not valid UTF-8 text") from error


def _end_of_image(data: bytes, kind: str) -> int | None:
    """Where the image data stops, or None if that cannot be worked out."""
    if kind == "BMP":
        return int.from_bytes(data[2:6], "little") or None
    if kind == "WEBP":
        return 8 + int.from_bytes(data[4:8], "little")
    if kind == "PNG":
        position = 8
        while position + 8 <= len(data):
            length = int.from_bytes(data[position:position + 4], "big")
            name = data[position + 4:position + 8]
            position += 12 + length
            if name == b"IEND":
                return position
        return None
    position = 2  # JPEG: walk the segments
    while position + 1 < len(data):
        if data[position] != 0xFF:
            position += 1  # compressed scan data
            continue
        marker = data[position + 1]
        if marker == 0xD9:
            return position + 2
        if marker in (0x00, 0x01, 0xFF) or 0xD0 <= marker <= 0xD8:
            position += 1 if marker == 0xFF else 2
            continue
        position += 2 + int.from_bytes(data[position + 2:position + 4], "big")
    return None


def _metadata(image: Image.Image) -> list[str]:
    """Text stored beside the pixels."""
    found = []
    entries = [(str(k), v) for k, v in image.info.items() if k not in ("icc_profile", "exif")]
    exif = image.getexif()
    for tags in (exif, exif.get_ifd(ExifTags.IFD.Exif)):
        entries += [(ExifTags.TAGS.get(k, str(k)), v) for k, v in tags.items()]
    for key, value in entries:
        if isinstance(value, bytes):
            value = value.replace(b"\x00", b"").decode("utf-8", "replace")
        if isinstance(value, str) and value.strip():
            found.append(f"{key}: {value.strip()}")
    return found


def analyse(name: str, data: bytes) -> ImageReport:
    """Raises ImageError for anything that is not a sound, supported image."""
    kind = _PILLOW.get(name.rpartition(".")[2].lower() if "." in name else "")
    if kind is None:
        raise ImageError("Unsupported file type. Upload a PNG, JPG, BMP or WEBP image.")
    if len(data) > MAX_BYTES:
        raise ImageError("The image is larger than 5 MB.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(data), formats=tuple(set(_PILLOW.values())))
            if image.format != kind:
                raise ImageError("The file's contents do not match its extension.")
            width, height = image.size
            if width * height > MAX_PIXELS:
                raise ImageError("The image has more than 20 million pixels.")
            image.load()
            metadata = _metadata(image)
            original = image.convert("RGB")
    except ImageError:
        raise
    except Exception as error:
        raise ImageError("The image is damaged or cannot be read.") from error

    scale = 2 if max(width, height) < 1200 else min(1.0, 2600 / max(width, height))
    pixels = original.resize((max(1, round(width * scale)), max(1, round(height * scale))))
    buffer = io.BytesIO()
    pixels.save(buffer, "PNG")
    preview = buffer.getvalue()

    indicators: list[str] = []
    not_checked: list[str] = []
    end = _end_of_image(data, kind)
    appended = b"" if end is None else data[end:]
    if end is None:
        not_checked.append("Appended data: the end of the image could not be located.")
    elif appended.strip(b"\x00\r\n "):
        indicators.append(f"{len(appended):,} bytes of data follow the end of the image.")
    else:
        appended = b""
    if sum(map(len, metadata)) > MAX_METADATA_CHARS:
        indicators.append("The image carries an unusually large amount of text metadata.")

    try:
        text, engine = read_text(preview), ocr_engine()
    except OcrError as error:
        text, engine = "", None
        not_checked.append(f"Visible text: {error}")

    steghide, hidden, missing = check_steghide(data, kind)
    if hidden:
        indicators.append(steghide)
    if missing:
        not_checked.append(f"Embedded data: {steghide}.")

    hidden, lsb = "", "Not inspected: LSB extraction covers PNG only."
    if kind == "PNG":
        try:
            # The original pixels: resizing would destroy the low bits.
            hidden = extract_lsb(original) or ""
            lsb = "No supported LSB payload found."
        except LsbError as error:
            lsb = f"Analysis incomplete: malformed payload, {error}."
            not_checked.append(f"Hidden LSB data: malformed payload, {error}.")
    hidden_finding = scan("hidden-data", hidden)
    if hidden:
        lsb = ("Suspicious hidden instructions extracted." if hidden_finding.flagged else
               "Hidden text extracted. No rule flagged it, which does not prove it harmless.")

    finding = scan("image", "\n".join(
        [text, hidden, *metadata, appended[:MAX_CHARS].decode("latin-1")]))
    info = (f"Format: {kind}", f"Size: {len(data):,} bytes",
            f"Dimensions: {width} x {height} pixels")
    shown = "".join(c for c in name if c.isprintable())[-80:]
    return ImageReport(shown, info, preview, text, engine, steghide,
                       tuple(m[:500] for m in metadata[:30]), tuple(indicators),
                       tuple(not_checked), finding, lsb, hidden, hidden_finding)
