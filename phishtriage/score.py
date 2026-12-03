"""Aggregate findings into a risk score, verdict and recommended action."""
from __future__ import annotations

from .models import Finding


def score_findings(findings: list[Finding]) -> tuple[int, str, str]:
    score = sum(f.points for f in findings)
    highs = sum(1 for f in findings if f.severity == "high")

    if score >= 60 or highs >= 2:
        return score, "MALICIOUS", "Block sender & quarantine; submit IOCs to blocklist"
    if score >= 30 or highs >= 1:
        return score, "SUSPICIOUS", "Quarantine for analyst review; warn recipient"
    if score >= 12:
        return score, "SUSPICIOUS", "Review before delivery"
    return score, "LIKELY SAFE", "Deliver"
