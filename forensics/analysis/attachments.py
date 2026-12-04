"""Attachment hashing and static triage."""
import hashlib
import io
import zipfile

from .common import FindingData

MAGIC = [
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"{\\rt", "rtf"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote"),
]
EXECUTABLE_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1",
                  "msi", "jar", "lnk", "cpl", "dll", "reg", "application", "appx", "msix"}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "gz", "cab", "ace", "arj", "tar"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xls", "doc", "ppt"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
DOCUMENT_EXT = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "odt", "one"}


def hashes(data: bytes):
    return {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def detect_type(data: bytes):
    for magic, name in MAGIC:
        if data.startswith(magic):
            if name == "zip":
                return _refine_zip(data)
            return name
    if data[0x8001:0x8006] == b"CD001":
        return "iso"
    head = data[:2048].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<form")):
        return "html"
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return "svg"
    return "unknown"


def _refine_zip(data):
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except zipfile.BadZipFile:
        return "zip"
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "ppt/presentation.xml" in names:
        return "pptx"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "zip"


def _ext(filename):
    parts = filename.lower().rsplit(".", 1)
    return parts[1] if len(parts) == 2 else ""


def zip_listing(data):
    """Return (names, encrypted) for a zip, or (None, False) if not a valid zip."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()[:500]
            return [i.filename for i in infos], any(i.flag_bits & 0x1 for i in infos)
    except (zipfile.BadZipFile, ValueError, OSError):
        return None, False


def triage(filename: str, content_type: str, data: bytes):
    """Static checks that don't need YARA. Returns (detected_type, findings)."""
    findings = []
    label = filename or "(unnamed attachment)"
    detected = detect_type(data)
    ext = _ext(filename)

    def add(severity, title, description, score, **evidence):
        findings.append(FindingData("attachment", severity, title, description,
                                    {"filename": filename, **evidence}, score))

    # Double extensions: invoice.pdf.exe, or padded with spaces to hide the real one.
    parts = filename.lower().split(".")
    if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXT | CONTAINER_EXT | HTML_EXT and parts[-2] in DOCUMENT_EXT:
        add("high", f"Double extension: {label}",
            f"The name looks like a .{parts[-2]} document but the real type is .{parts[-1]}.", 30)
    if "‮" in filename:
        add("critical", f"Right-to-left override in filename: {label!r}",
            "Unicode RLO reverses the displayed extension (e.g. 'exe.pdf' displayed for 'fdp.exe').", 40)
    if "  " in filename:
        add("medium", "Whitespace padding in filename", "Long runs of spaces push the real extension out of view.", 10)

    if ext in EXECUTABLE_EXT or detected in ("pe", "elf", "lnk", "jar"):
        add("critical", f"Executable attachment: {label}", f"Detected type '{detected}'.", 40, detected_type=detected)
    elif ext in ("iso", "img", "vhd", "vhdx") or detected == "iso":
        add("high", f"Disk image attachment: {label}",
            "ISO/IMG containers bypass Mark-of-the-Web and are a common malware delivery vector.", 30)
    elif ext in HTML_EXT or detected in ("html", "svg"):
        add("high", f"HTML/SVG attachment: {label}",
            "Local HTML files are used for credential phishing pages and HTML smuggling.", 25)
    elif ext == "one" or detected == "onenote":
        add("high", f"OneNote attachment: {label}", "OneNote files have been widely abused to deliver malware.", 25)
    elif ext in MACRO_EXT or (detected == "ole" and ext not in ("msg",)):
        add("medium", f"Office document that can carry macros: {label}", "", 10)

    # Extension vs content mismatch
    expected = {"pdf": {"pdf"}, "docx": {"docx"}, "xlsx": {"xlsx"}, "pptx": {"pptx"}, "zip": {"zip"},
                "doc": {"ole", "rtf"}, "xls": {"ole"}, "ppt": {"ole"}, "png": {"png"}, "jpg": {"jpeg"},
                "jpeg": {"jpeg"}, "gif": {"gif"}, "rtf": {"rtf"}}.get(ext)
    if expected and detected != "unknown" and detected not in expected:
        add("high", f"Extension mismatch: {label}", f"Named .{ext} but content is '{detected}'.", 25,
            detected_type=detected)

    if detected == "zip" or ext in ("zip",):
        names, encrypted = zip_listing(data)
        if encrypted:
            add("high", f"Password-protected archive: {label}",
                "Encryption prevents gateway scanning; the password is usually in the email body.", 25)
        if names:
            risky = [n for n in names if _ext(n) in EXECUTABLE_EXT | HTML_EXT | {"iso", "img", "one"}]
            executables = [n for n in risky if _ext(n) in EXECUTABLE_EXT]
            if risky:
                add("critical" if executables else "high", f"Archive contains risky files: {label}",
                    "Members: " + ", ".join(risky[:10]) + (" (executable payload)" if executables else ""),
                    40 if executables else 30, members=risky[:20])
    return detected, findings
