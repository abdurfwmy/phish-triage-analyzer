"""Attachment risk analysis."""
from __future__ import annotations

from .models import ParsedEmail, Finding

_EXECUTABLE = {"exe", "scr", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "bat",
               "cmd", "ps1", "jar", "hta", "msi", "lnk", "cpl"}
_MACRO = {"docm", "xlsm", "pptm", "dotm", "xlam"}
_ARCHIVE = {"zip", "rar", "7z", "iso", "img", "gz", "cab"}
_HTML = {"htm", "html", "shtml"}
_LEGACY_OFFICE = {"doc", "xls", "ppt", "rtf"}


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def analyze_attachments(pe: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for att in pe.attachments:
        name = att.filename
        ext = _ext(name)
        parts = name.lower().split(".")

        if ext in _EXECUTABLE:
            findings.append(Finding("attachment", "high", 30, f"Executable/script attachment: {name}"))
        elif ext in _MACRO:
            findings.append(Finding("attachment", "high", 26, f"Macro-enabled Office file: {name}"))
        elif ext in _HTML:
            findings.append(Finding("attachment", "medium", 18, f"HTML attachment (credential-harvest risk): {name}"))
        elif ext in _ARCHIVE:
            findings.append(Finding("attachment", "medium", 14, f"Archive attachment (may hide payload): {name}"))
        elif ext in _LEGACY_OFFICE:
            findings.append(Finding("attachment", "low", 8, f"Legacy Office file (macro-capable): {name}"))

        # Double extension, e.g. invoice.pdf.exe
        if len(parts) >= 3 and parts[-1] in _EXECUTABLE and parts[-2] in ("pdf", "doc", "docx", "xls", "jpg", "png", "txt"):
            findings.append(Finding("attachment", "high", 30, f"Double-extension disguise: {name}"))
    return findings
