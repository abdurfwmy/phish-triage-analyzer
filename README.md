# Phishing Email Triage Analyzer

**Automated first-pass analysis of reported phishing emails.** Point it at a raw `.eml` file and it parses the message, runs SPF/DKIM/DMARC and header checks, detects brand-impersonation and lookalike (typosquat) sender domains, analyses every URL and attachment, scans the body for social-engineering lures, extracts IOCs, and returns a **verdict — MALICIOUS / SUSPICIOUS / LIKELY SAFE — with a written reason for every point of risk.**

It's the email-security counterpart to my [Home SOC Lab](https://github.com/abdurfwmy/home-soc-lab) and [SOC Alert Triage Bot](https://github.com/abdurfwmy/soc-alert-triage-bot): triaging reported phishing is one of the most common Tier-1 SOC tasks, and this does the mechanical part consistently.

![Phishing triage report](docs/phishing_report.png)

---

## Why

Email is the number-one way attackers get in, and a Tier-1 analyst's inbox fills up with user-reported "is this a phish?" messages. Each one needs the same checks: *did it really come from who it claims? do the links go where they say? is the attachment dangerous? is it pressuring the user?* This tool runs all of those in a second and hands back a verdict plus a clean IOC list ready for blocklisting — so the analyst decides, instead of digging.

## What it checks

| Area | Checks |
|---|---|
| **Authentication** | SPF, DKIM, DMARC results; missing Authentication-Results; Return-Path and Reply-To domain mismatches |
| **Sender** | Display-name brand impersonation; lookalike / typosquat domains (edit-distance + homoglyph, e.g. `0ffice365` vs `office365`); freemail posing as a brand |
| **URLs** | Raw-IP links, `@` userinfo obfuscation, punycode/homograph, URL shorteners, suspicious TLDs, credential-themed paths, and **link text that disagrees with the real destination** |
| **Attachments** | Executables/scripts, macro-enabled Office files, HTML attachments, archives, double extensions (`invoice.pdf.exe`); SHA-256 of each |
| **Content** | Urgency/pressure language, credential & payment requests, generic greetings |

Every finding is scored transparently and shown with its point value, so the verdict is auditable rather than a black box.

## Quick start

No third-party runtime dependencies — Python 3.10+ standard library only.

```bash
git clone https://github.com/abdurfwmy/phish-triage-analyzer.git
cd phish-triage-analyzer

# analyse the bundled samples (2 phishing, 1 benign)
python -m phishtriage --dir data/samples --out-dir out
# or a single email:
python -m phishtriage --email path/to/reported.eml

# open out/phishing_report.html for the full report
```

## Verdicts

| Verdict | Trigger | Recommended action |
|---|---|---|
| **MALICIOUS** | risk ≥ 60, or ≥ 2 high-severity findings | Block sender & quarantine; submit IOCs to blocklist |
| **SUSPICIOUS** | risk ≥ 30, or ≥ 1 high-severity finding | Quarantine for analyst review; warn recipient |
| **LIKELY SAFE** | low/no indicators | Deliver |

## Sample output

```
====================================================================
 PHISHING TRIAGE
====================================================================
 [LIKELY SAFE] score=  0  newsletter@techweekly.com          Your weekly tech digest
 [MALICIOUS  ] score=153  alerts@secure-combank-verify.com   Your account has been locked
 [MALICIOUS  ] score=149  security@0ffice365-support.com     Microsoft 365 password expires
====================================================================

# Your account has been locked  ->  MALICIOUS (Block sender & quarantine; submit IOCs)
   - [high] Display name impersonates Commercial Bank but sends from unrelated domain
   - [high] URL uses a raw IP address: http://185.220.101.47/combank-login
   - [high] DMARC fail — message fails domain alignment policy
   - [medium] HTML attachment (credential-harvest risk): Account-Verification.html
   ...
```

It also writes **`out/iocs.json`** — sender, domains, URLs and attachment hashes — ready to push to a blocklist or threat-intel platform.

## Project structure

```
phishtriage/
  parser.py        parse .eml -> headers, bodies, attachments (+ SHA-256)
  auth.py          SPF / DKIM / DMARC + envelope mismatch analysis
  sender.py        brand-impersonation + lookalike-domain detection
  urls.py          URL extraction and analysis
  attachments.py   attachment risk scoring
  content.py       urgency / credential-lure heuristics
  iocs.py          IOC collection
  score.py         risk scoring + verdict
  report.py        console + HTML + JSON output
  analyze.py       pipeline
  cli.py           command-line entry point
data/samples/      example phishing + benign emails
tests/             pytest suite
```

## Tests

```bash
pip install pytest
pytest -q        # 8 passing
```

Covers parsing (headers, attachments, hashes), URL analysis (IP links, mismatched text, shorteners), and the end-to-end verdicts on the samples.

## Offline by design

Every check runs locally with no network calls, so it's safe to run on a suspicious email without touching attacker infrastructure. Natural next steps for live enrichment:

- VirusTotal / URLhaus lookups for URLs and attachment hashes
- AbuseIPDB for sender IPs
- A maintained typosquat/brand feed in place of the bundled `brands.csv`
- A `.msg` (Outlook) parser alongside `.eml`

## Author

**Abdurrahman Fawmy** — BSc (Hons) Cyber Security & Digital Forensics
[Portfolio](https://abdurfwmy.github.io) · [LinkedIn](https://linkedin.com/in/abdurfwmy) · [GitHub](https://github.com/abdurfwmy)

## License

MIT — see [LICENSE](LICENSE).
