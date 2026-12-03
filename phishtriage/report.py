"""Render analysis results: console, JSON IOCs, and an HTML analyst report."""
from __future__ import annotations
import html
import json
import os
from dataclasses import asdict

from .models import Analysis

_VERDICT_COLOR = {"MALICIOUS": "#b00020", "SUSPICIOUS": "#d9730d", "LIKELY SAFE": "#3f8f3f"}
_SEV_COLOR = {"high": "#b00020", "medium": "#d9730d", "low": "#b59a00", "info": "#5f6b7a"}


def console_line(a: Analysis) -> str:
    return (f"[{a.verdict:<11}] score={a.score:>3}  {a.email.from_addr:<34} "
            f"{a.email.subject[:40]}")


def console_summary(results: list[Analysis]) -> str:
    out = ["=" * 68, " PHISHING TRIAGE", "=" * 68]
    for a in results:
        out.append(" " + console_line(a))
    out.append("=" * 68)
    return "\n".join(out)


def write_json(results: list[Analysis], path: str) -> None:
    payload = [{"from": a.email.from_addr, "subject": a.email.subject,
                "verdict": a.verdict, "score": a.score, "action": a.action,
                "findings": [asdict(f) for f in a.findings], "iocs": a.iocs}
               for a in results]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def _card(a: Analysis) -> str:
    e = a.email
    rows = "".join(
        f"<tr><td class='sev' style='color:{_SEV_COLOR[f.severity]}'>{f.severity.upper()}</td>"
        f"<td class='cat'>{f.category}</td><td>{html.escape(f.detail)}</td>"
        f"<td class='pts'>+{f.points}</td></tr>"
        for f in a.findings)
    if not rows:
        rows = "<tr><td colspan='4' class='none'>No phishing indicators found.</td></tr>"
    iocs = html.escape(", ".join(a.iocs.get("domains", [])) or "—")
    return f"""
    <div class="card">
      <div class="top">
        <span class="verdict" style="background:{_VERDICT_COLOR[a.verdict]}">{a.verdict}</span>
        <span class="score">risk {a.score}</span>
        <span class="action">{html.escape(a.action)}</span>
      </div>
      <div class="subj">{html.escape(e.subject) or '(no subject)'}</div>
      <div class="meta">From: {html.escape(e.from_display)} &lt;{html.escape(e.from_addr)}&gt;
        &nbsp;·&nbsp; Reply-To: {html.escape(e.reply_to or '—')}
        &nbsp;·&nbsp; Attachments: {len(e.attachments)}</div>
      <table class="findings"><tr><th>Severity</th><th>Type</th><th>Finding</th><th>Pts</th></tr>{rows}</table>
      <div class="iocs"><b>IOC domains:</b> {iocs}</div>
    </div>"""


def write_html(results: list[Analysis], path: str) -> None:
    cards = "".join(_card(a) for a in results)
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Phishing Triage Report</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#0f1419;color:#e6e6e6;margin:0;padding:24px}}
 h1{{font-size:20px;margin:0 0 16px}}
 .card{{background:#161b22;border:1px solid #27313c;border-radius:8px;padding:14px 16px;margin-bottom:12px}}
 .top{{display:flex;align-items:center;gap:12px;margin-bottom:6px}}
 .verdict{{color:#fff;font-weight:700;border-radius:4px;padding:2px 10px;font-size:12px;letter-spacing:.4px}}
 .score{{color:#8b98a5;font-size:12px}} .action{{color:#c9d1d9;font-size:12px;margin-left:auto}}
 .subj{{font-size:15px;font-weight:600;margin:2px 0}}
 .meta{{color:#8b98a5;font-size:12px;margin-bottom:8px}}
 table.findings{{width:100%;border-collapse:collapse;font-size:12.5px;margin-bottom:8px}}
 table.findings th{{text-align:left;color:#8b98a5;font-weight:600;border-bottom:1px solid #27313c;padding:3px 6px}}
 table.findings td{{padding:3px 6px;border-bottom:1px solid #1c232c;vertical-align:top}}
 td.sev{{font-weight:700;white-space:nowrap}} td.cat{{color:#8b98a5}} td.pts{{color:#8b98a5;text-align:right}}
 td.none{{color:#3f8f3f}}
 .iocs{{font-size:12px;color:#aab4bf;word-break:break-all}}
</style></head><body>
 <h1>Phishing Triage Report &middot; {len(results)} email(s)</h1>
 {cards}
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)
