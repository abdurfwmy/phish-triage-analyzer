"""Command-line entry point.

  python -m phishtriage --email data/samples/phish_office365.eml
  python -m phishtriage --dir data/samples --out-dir out
"""
from __future__ import annotations
import argparse
import glob
import os
import sys

from .analyze import analyze_file
from .report import console_summary, console_line, write_html, write_json


def main(argv=None) -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = argparse.ArgumentParser(prog="phishtriage", description="Automated phishing email triage.")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--email", help="Path to a single .eml file.")
    g.add_argument("--dir", default=os.path.join(here, "data", "samples"),
                   help="Directory of .eml files (default: bundled samples).")
    p.add_argument("--out-dir", default=os.path.join(here, "out"),
                   help="Where to write the HTML report and IOC JSON.")
    args = p.parse_args(argv)

    if args.email:
        paths = [args.email]
    else:
        paths = sorted(glob.glob(os.path.join(args.dir, "*.eml")))
    if not paths:
        print("error: no .eml files found", file=sys.stderr)
        return 2

    results = []
    for path in paths:
        if not os.path.exists(path):
            print(f"warning: not found: {path}", file=sys.stderr)
            continue
        results.append(analyze_file(path))

    print(console_summary(results))
    for a in results:
        print(f"\n# {a.email.subject[:60]}  ->  {a.verdict} ({a.action})")
        for f in a.findings:
            print(f"   - [{f.severity}] {f.detail}")

    os.makedirs(args.out_dir, exist_ok=True)
    html_path = os.path.join(args.out_dir, "phishing_report.html")
    json_path = os.path.join(args.out_dir, "iocs.json")
    write_html(results, html_path)
    write_json(results, json_path)
    print(f"\nHTML report : {html_path}")
    print(f"IOC export  : {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
