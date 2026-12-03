"""Sender analysis: brand-impersonation display names and lookalike (typosquat) domains."""
from __future__ import annotations
import csv
import os

from .models import ParsedEmail, Finding

_FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me"}
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s"})


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


class BrandDB:
    def __init__(self, path: str):
        self.brands = []   # list[(name, domain)]
        if os.path.exists(path):
            with open(path, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    self.brands.append((row["brand"].strip(), row["domain"].strip().lower()))

    @property
    def domains(self) -> set:
        return {d for _, d in self.brands}


def analyze_sender(pe: ParsedEmail, brands: BrandDB) -> list[Finding]:
    findings: list[Finding] = []
    dom = pe.from_domain
    if not dom:
        return findings

    # Exact match to a known brand domain -> trusted, no finding.
    if dom in brands.domains:
        return findings

    norm = dom.translate(_HOMOGLYPH)
    for name, bdom in brands.brands:
        d = _levenshtein(dom, bdom)
        dn = _levenshtein(norm, bdom.translate(_HOMOGLYPH))
        if 1 <= min(d, dn) <= 2:
            findings.append(Finding("sender", "high", 28,
                                    f"Lookalike domain: '{dom}' resembles {name} ('{bdom}')"))
            break

    # Display name claims a brand the domain does not back up.
    disp = pe.from_display.lower()
    for name, bdom in brands.brands:
        if name.lower() in disp and dom != bdom and not dom.endswith("." + bdom):
            tag = "freemail" if dom in _FREEMAIL else "unrelated domain"
            findings.append(Finding("sender", "high", 24,
                                    f"Display name impersonates {name} but sends from {tag} '{dom}'"))
            break
    return findings
