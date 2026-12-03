#!/usr/bin/env bash
# Analyse the bundled sample emails (2 phishing, 1 benign).
set -e
cd "$(dirname "$0")"
python -m phishtriage --dir data/samples --out-dir out
echo
echo "Open out/phishing_report.html to view the full report."
