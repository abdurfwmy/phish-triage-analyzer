import os
from phishtriage.parser import parse_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.path.join(ROOT, "data", "samples")


def test_parses_headers_and_body():
    pe = parse_file(os.path.join(S, "phish_office365.eml"))
    assert pe.from_addr == "security@0ffice365-support.com"
    assert pe.from_domain == "0ffice365-support.com"
    assert pe.from_display == "Microsoft 365 Security"
    assert "expire" in pe.html_body.lower()
    assert "spf=fail" in pe.auth_results


def test_parses_attachment_with_hash():
    pe = parse_file(os.path.join(S, "phish_bank.eml"))
    assert len(pe.attachments) == 1
    att = pe.attachments[0]
    assert att.filename == "Account-Verification.html"
    assert len(att.sha256) == 64
