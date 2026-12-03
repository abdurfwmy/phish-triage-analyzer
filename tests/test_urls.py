from phishtriage.models import ParsedEmail
from phishtriage.urls import analyze_urls, extract_urls


def test_detects_ip_url():
    pe = ParsedEmail(text_body="click http://185.220.101.47/combank-login now")
    findings, urls = analyze_urls(pe)
    assert any("raw IP" in f.detail for f in findings)
    assert "http://185.220.101.47/combank-login" in urls


def test_detects_mismatched_link_text():
    pe = ParsedEmail(html_body='<a href="http://evil.com/login">https://login.microsoftonline.com</a>')
    findings, _ = analyze_urls(pe)
    assert any("Link text shows" in f.detail for f in findings)


def test_flags_shortener_and_sus_tld():
    pe = ParsedEmail(text_body="see https://bit.ly/abc and http://login.secure.xyz/verify")
    findings, _ = analyze_urls(pe)
    details = " ".join(f.detail for f in findings)
    assert "shortener" in details.lower()
    assert ".xyz" in details
