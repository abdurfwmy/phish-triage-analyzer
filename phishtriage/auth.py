"""Email-authentication and header analysis: SPF, DKIM, DMARC and envelope mismatches."""
from __future__ import annotations
import re

from .models import ParsedEmail, Finding

_RES = {}


def _result(auth: str, mech: str) -> str | None:
    m = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)",
                  auth, re.IGNORECASE)
    return m.group(1).lower() if m else None


def analyze_auth(pe: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    auth = pe.auth_results or ""

    if not auth:
        findings.append(Finding("auth", "medium", 12,
                                "No Authentication-Results header — SPF/DKIM/DMARC could not be verified"))
    else:
        spf, dkim, dmarc = _result(auth, "spf"), _result(auth, "dkim"), _result(auth, "dmarc")
        if spf in ("fail", "softfail"):
            findings.append(Finding("auth", "high" if spf == "fail" else "medium",
                                    20 if spf == "fail" else 10, f"SPF {spf} — sender not authorised for the domain"))
        if dkim in ("fail", "none"):
            findings.append(Finding("auth", "medium", 12,
                                    f"DKIM {dkim} — message signature missing or invalid"))
        if dmarc == "fail":
            findings.append(Finding("auth", "high", 20,
                                    "DMARC fail — message fails domain alignment policy"))

    # Envelope / reply mismatches
    if pe.return_path and pe.from_domain and pe.return_path.split("@")[-1] != pe.from_domain:
        findings.append(Finding("auth", "medium", 12,
                                f"Return-Path domain ({pe.return_path.split('@')[-1]}) differs from From domain ({pe.from_domain})"))
    if pe.reply_to and pe.from_domain and pe.reply_to.split("@")[-1] != pe.from_domain:
        findings.append(Finding("auth", "medium", 10,
                                f"Reply-To domain ({pe.reply_to.split('@')[-1]}) differs from From domain ({pe.from_domain})"))
    return findings
