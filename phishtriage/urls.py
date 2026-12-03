"""URL extraction and analysis from the email body."""
from __future__ import annotations
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from .models import ParsedEmail, Finding

_URL_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)
_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
_SUS_TLDS = {"zip", "mov", "top", "xyz", "tk", "gq", "ml", "cf", "ga", "country", "click", "link", "work"}
_CRED_KW = ("login", "verify", "secure", "account", "update", "confirm", "signin", "password", "unlock")


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pairs = []            # (href, text)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.pairs.append((self._href, "".join(self._text).strip()))
            self._href = None


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def extract_urls(pe: ParsedEmail) -> list[str]:
    urls = set(_URL_RE.findall(pe.text_body))
    urls.update(_URL_RE.findall(pe.html_body))
    p = _Anchors()
    try:
        p.feed(pe.html_body)
    except Exception:
        pass
    for href, _ in p.pairs:
        if href and href.lower().startswith("http"):
            urls.add(href)
    return sorted(urls)


def analyze_urls(pe: ParsedEmail) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    urls = extract_urls(pe)

    for url in urls:
        host = _host(url)
        if re.match(r"\d{1,3}(\.\d{1,3}){3}$", host):
            findings.append(Finding("url", "high", 22, f"URL uses a raw IP address: {url[:80]}"))
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            findings.append(Finding("url", "high", 20, f"URL contains '@' userinfo obfuscation: {url[:80]}"))
        if host.startswith("xn--") or ".xn--" in host:
            findings.append(Finding("url", "high", 20, f"Punycode (possible homograph) domain: {host}"))
        if host in _SHORTENERS:
            findings.append(Finding("url", "medium", 12, f"URL shortener hides destination: {host}"))
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in _SUS_TLDS:
            findings.append(Finding("url", "medium", 10, f"Suspicious TLD '.{tld}': {host}"))
        path = url.split(host, 1)[-1].lower() if host else url.lower()
        if any(k in path for k in _CRED_KW):
            findings.append(Finding("url", "low", 6, f"Credential-themed URL path: {url[:80]}"))

    # Mismatched link text vs destination (classic phishing tell)
    p = _Anchors()
    try:
        p.feed(pe.html_body)
    except Exception:
        pass
    for href, text in p.pairs:
        thost, hhost = _host(text if text.startswith("http") else "http://" + text), _host(href)
        if thost and hhost and thost != hhost and "." in text:
            findings.append(Finding("url", "high", 24,
                                    f"Link text shows '{thost}' but points to '{hhost}'"))
    return findings, urls
