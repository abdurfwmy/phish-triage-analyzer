"""Collect indicators of compromise for sharing / blocklisting."""
from __future__ import annotations
from urllib.parse import urlparse

from .models import ParsedEmail


def collect_iocs(pe: ParsedEmail, urls: list[str]) -> dict:
    domains = set()
    for u in urls:
        try:
            h = (urlparse(u).hostname or "").lower()
        except ValueError:
            h = ""
        if h:
            domains.add(h)
    if pe.from_domain:
        domains.add(pe.from_domain)
    return {
        "sender": pe.from_addr,
        "sender_domain": pe.from_domain,
        "reply_to": pe.reply_to,
        "urls": urls,
        "domains": sorted(domains),
        "attachment_sha256": [a.sha256 for a in pe.attachments],
    }
