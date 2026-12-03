import os
from phishtriage.analyze import analyze_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.path.join(ROOT, "data", "samples")


def test_office365_phish_is_malicious():
    a = analyze_file(os.path.join(S, "phish_office365.eml"))
    assert a.verdict == "MALICIOUS"
    cats = {f.category for f in a.findings}
    assert "auth" in cats and "sender" in cats and "url" in cats
    assert any("impersonates" in f.detail for f in a.findings)


def test_bank_phish_flags_attachment_and_ip():
    a = analyze_file(os.path.join(S, "phish_bank.eml"))
    assert a.verdict == "MALICIOUS"
    assert any(f.category == "attachment" for f in a.findings)
    assert any("raw IP" in f.detail for f in a.findings)
    assert a.iocs["attachment_sha256"]


def test_benign_newsletter_is_safe():
    a = analyze_file(os.path.join(S, "benign_newsletter.eml"))
    assert a.verdict == "LIKELY SAFE"
    assert a.findings == []
