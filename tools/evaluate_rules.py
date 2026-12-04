#!/usr/bin/env python3
"""
evaluate_rules.py - rebuild every rule-result table in research/ from the
CURRENT rules in detections/, so published numbers cannot drift from the rules.

Inputs:  a phishing .eml folder, a benign .eml folder, and the feature CSVs
         written by corpus_scan.py for each.
Outputs (in --out, default research/):
  per_message_rule_hits.csv  one row per phishing message: every Sigma and YARA
                             rule (0/1) plus the two authentication baselines
  rule_eval.csv              per rule: phishing hits, template-campaign hits,
                             link-less hits, benign hits
  coverage.csv               the four approaches in research/RESULTS.md Finding 2

Usage:
  python3 -I tools/evaluate_rules.py PHISH_DIR BENIGN_DIR \
      research/phish_features.csv research/ham_features.csv
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

import pandas as pd

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import sigma_eval as se  # noqa: E402


def hits(eml_dir, sigma, yr):
    rows = []
    for f in sorted(os.listdir(eml_dir)):
        if not f.endswith(".eml"):
            continue
        raw = open(os.path.join(eml_dir, f), "rb").read()
        ev = se.event_from_bytes(raw)
        row = {"file": f}
        for name, rule in sigma.items():
            row[name] = int(se.matches(rule, ev))
        matched = {m.rule for m in yr.match(data=raw, timeout=30)} if yr else set()
        for name in yr_names(yr):
            row[name] = int(name in matched)
        rows.append(row)
    return pd.DataFrame(rows)


def yr_names(yr):
    return [r.identifier for r in yr] if yr else []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("phish_dir"); ap.add_argument("benign_dir")
    ap.add_argument("phish_features"); ap.add_argument("benign_features")
    ap.add_argument("--out", default=str(ROOT / "research"))
    a = ap.parse_args()

    sigma = {p.stem: se.load(p) for p in sorted((ROOT / "detections" / "sigma").glob("*.yml"))}
    import yara
    yr = yara.compile(filepath=str(ROOT / "detections" / "yara" / "phishing_kit_hash_busting.yar"))
    rules = list(sigma) + yr_names(yr)

    pf = pd.read_csv(a.phish_features, low_memory=False)
    bf = pd.read_csv(a.benign_features, low_memory=False)
    ph = hits(a.phish_dir, sigma, yr).merge(pf[["file", "sha256", "year", "spf", "dkim", "dmarc", "linkless", "subject"]], on="file")
    bh = hits(a.benign_dir, sigma, yr)

    for d in (ph,):
        d["BASE_dmarc_fail"] = (d.dmarc == "fail").astype(int)
        d["BASE_any_auth_fail"] = (d.spf.isin(["fail", "softfail"]) | (d.dkim == "fail") | (d.dmarc == "fail")).astype(int)

    # the sample-10 template campaign, excluding the collector's own forwards
    subj = ph.subject.fillna("")
    fam = (subj.str.contains("unusual sign", case=False) & subj.str.contains("microsoft", case=False)
           & ~subj.str.match(r"(?i)^\s*(fw|fwd|enc|re)\s*:"))
    link = ph.linkless == 1

    out = pathlib.Path(a.out)
    cols = ["file", "sha256", "year", "dmarc", "BASE_dmarc_fail", "BASE_any_auth_fail"] + rules
    ph[cols].to_csv(out / "per_message_rule_hits.csv", index=False)

    rows = []
    for r in ["BASE_dmarc_fail", "BASE_any_auth_fail"] + rules:
        rows.append({
            "rule": r,
            "type": "baseline" if r.startswith("BASE") else ("sigma" if r in sigma else "yara"),
            "phish_hits": int(ph[r].sum()),
            "phish_pct": round(ph[r].mean() * 100, 2),
            "template_campaign": f"{int(ph.loc[fam, r].sum())}/{int(fam.sum())}",
            "linkless": f"{int(ph.loc[link, r].sum())}/{int(link.sum())}",
            "benign_hits": "n/a (no auth headers)" if r.startswith("BASE") else f"{int(bh[r].sum())}/{len(bh)}",
        })
    pd.DataFrame(rows).to_csv(out / "rule_eval.csv", index=False)

    sig_union = ph[list(sigma)].max(axis=1).astype(bool)
    anyfail = ph.BASE_any_auth_fail.astype(bool)
    appr = [("DMARC = fail only", ph.BASE_dmarc_fail.astype(bool)),
            ("Any SPF/DKIM/DMARC failure", anyfail),
            (f"New header rules ({len(sigma)} Sigma)", sig_union),
            ("Auth failure OR new rules", anyfail | sig_union)]
    pd.DataFrame([{"approach": n, "all_phish": int(m.sum()), "linkless": int(m[link].sum()),
                   "template_family": int(m[fam].sum())} for n, m in appr]).to_csv(out / "coverage.csv", index=False)

    print(pd.DataFrame(rows).to_string(index=False))
    print(f"\ntemplate campaign n={int(fam.sum())}  linkless n={int(link.sum())}  benign n={len(bh)}")


if __name__ == "__main__":
    main()
