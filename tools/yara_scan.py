#!/usr/bin/env python3
"""Run the YARA rules over a directory of .eml files; print hits per rule (or CSV with --csv)."""
import argparse, collections, csv, os, sys
import yara

ap = argparse.ArgumentParser()
ap.add_argument("rules"); ap.add_argument("eml_dir"); ap.add_argument("--csv")
a = ap.parse_args()
r = yara.compile(filepath=a.rules)
files = sorted(f for f in os.listdir(a.eml_dir) if f.endswith(".eml"))
counts, rows = collections.Counter(), []
for f in files:
    hits = {m.rule for m in r.match(os.path.join(a.eml_dir, f), timeout=30)}
    counts.update(hits)
    rows.append({"file": f, "hits": "|".join(sorted(hits))})
print(f"{len(files)} files")
for k, v in sorted(counts.items()):
    print(f"  {k:42s} {v}")
if a.csv:
    with open(a.csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["file", "hits"]); w.writeheader(); w.writerows(rows)
