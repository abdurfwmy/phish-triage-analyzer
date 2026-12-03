"""Run the full analysis pipeline on one parsed email."""
from __future__ import annotations
import os

from .parser import parse_file
from .auth import analyze_auth
from .sender import analyze_sender, BrandDB
from .urls import analyze_urls
from .attachments import analyze_attachments
from .content import analyze_content
from .iocs import collect_iocs
from .score import score_findings
from .models import Analysis

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def analyze_file(path: str, brands: BrandDB | None = None) -> Analysis:
    brands = brands or BrandDB(os.path.join(_DATA, "brands.csv"))
    pe = parse_file(path)

    findings = []
    findings += analyze_auth(pe)
    findings += analyze_sender(pe, brands)
    url_findings, urls = analyze_urls(pe)
    findings += url_findings
    findings += analyze_attachments(pe)
    findings += analyze_content(pe)

    severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), -f.points))

    score, verdict, action = score_findings(findings)
    return Analysis(email=pe, findings=findings, score=score, verdict=verdict,
                    action=action, iocs=collect_iocs(pe, urls))
