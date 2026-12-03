"""Body content heuristics: urgency, credential lures, generic greetings."""
from __future__ import annotations
import re

from .models import ParsedEmail, Finding

_URGENCY = ("urgent", "immediately", "within 24 hours", "within 24hrs", "act now", "final notice",
            "account will be suspended", "account has been locked", "account suspended",
            "your account will be closed", "failure to", "expire", "last warning")
_CRED = ("verify your account", "confirm your password", "update your payment", "verify your identity",
         "confirm your identity", "re-enter your password", "validate your account", "unlock your account",
         "update your billing", "confirm your account details")
_GREETING = ("dear customer", "dear user", "dear account holder", "dear member", "dear client", "valued customer")


def _text(pe: ParsedEmail) -> str:
    html_stripped = re.sub(r"<[^>]+>", " ", pe.html_body)
    return f"{pe.subject}\n{pe.text_body}\n{html_stripped}".lower()


def analyze_content(pe: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    body = _text(pe)

    hits = sorted({w for w in _URGENCY if w in body})
    if hits:
        findings.append(Finding("content", "medium", 10,
                                "Urgency / pressure language: " + ", ".join(hits[:4])))

    cred = sorted({w for w in _CRED if w in body})
    if cred:
        findings.append(Finding("content", "high", 16,
                                "Credential/payment request: " + ", ".join(cred[:3])))

    greet = [w for w in _GREETING if w in body]
    if greet:
        findings.append(Finding("content", "low", 5, f"Generic greeting ('{greet[0]}')"))
    return findings
