"""Shared data structures."""
from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    auth_results: str = ""          # raw Authentication-Results header
    received: list = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list = field(default_factory=list)  # list[Attachment]


@dataclass
class Finding:
    """A single observation that moves the risk score, with an audit trail."""
    category: str                   # auth | sender | url | attachment | content
    severity: str                   # high | medium | low | info
    points: int
    detail: str


@dataclass
class Analysis:
    email: ParsedEmail
    findings: list = field(default_factory=list)   # list[Finding]
    score: int = 0
    verdict: str = "LIKELY SAFE"    # MALICIOUS | SUSPICIOUS | LIKELY SAFE
    action: str = "Deliver"
    iocs: dict = field(default_factory=dict)
