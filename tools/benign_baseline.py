#!/usr/bin/env python3
"""
benign_baseline.py - measure false positives of the project's rules on YOUR OWN
legitimate mail, and output only aggregate numbers that are safe to publish.

Input: a Google Takeout .mbox (or any mbox), or a folder of .eml files.
Output:
  * baseline_summary.json  - counts only: authentication distribution, signal
    rates, per-rule hit counts. No addresses, subjects, bodies or IDs. Safe to commit.
  * baseline_hits_PRIVATE.csv (only with --review) - for each rule hit, the
    sender DOMAIN and rule name, so you can check privately whether a hit is a
    real false positive. Never commit this file.

Nothing is fetched, rendered or executed. Messages are read once, in memory.

Usage:
  python3 -I tools/benign_baseline.py ~/Takeout/Mail/Inbox.mbox
  python3 -I tools/benign_baseline.py ~/Takeout/Mail/Inbox.mbox --review
  python3 -I tools/benign_baseline.py some_folder_of_eml/ --exclude-label Spam
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import mailbox
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sigma_eval as se  # noqa: E402
from corpus_scan import features  # noqa: E402

ROOT = HERE.parent


def iter_messages(src: str, exclude_labels: set[str]):
    """Yield raw message bytes from an mbox file or a folder of .eml files."""
    p = pathlib.Path(src)
    if p.is_dir():
        for f in sorted(p.iterdir()):
            if f.suffix == ".eml":
                yield f.read_bytes()
        return
    for msg in mailbox.mbox(str(p), create=False):
        labels = {l.strip() for l in str(msg.get("X-Gmail-Labels", "")).split(",") if l.strip()}
        if labels & exclude_labels:
            continue
        yield msg.as_bytes()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", help=".mbox file or folder of .eml files")
    ap.add_argument("--out", default="baseline_summary.json")
    ap.add_argument("--review", action="store_true", help="also write baseline_hits_PRIVATE.csv (do not commit)")
    ap.add_argument("--exclude-label", action="append", default=["Spam", "Trash"],
                    help="Gmail labels to skip (Takeout X-Gmail-Labels). Default: Spam, Trash")
    a = ap.parse_args()

    sigma = {f.stem: se.load(f) for f in sorted((ROOT / "detections" / "sigma").glob("*.yml"))}
    try:
        import yara
        yr = yara.compile(filepath=str(ROOT / "detections" / "yara" / "phishing_kit_hash_busting.yar"))
    except ImportError:
        yr = None

    tmp = pathlib.Path(".baseline_tmp.eml")  # corpus_scan.features() reads from a path
    n, errors = 0, 0
    auth = {k: collections.Counter() for k in ("spf", "dkim", "dmarc")}
    signals = collections.Counter()
    rule_hits = collections.Counter()
    private_rows = []
    sig_names = ["linkless", "reply_diverted", "reply_webmail", "brand_offdomain", "from_malformed",
                 "phone_cta", "cl_in_pixel", "sign_in_typo"]
    try:
        for raw in iter_messages(a.source, set(a.exclude_label)):
            n += 1
            try:
                tmp.write_bytes(raw)
                f = features(str(tmp))
            except Exception:
                errors += 1
                continue
            for k in auth:
                auth[k][f[k]] += 1
            for s in sig_names:
                signals[s] += int(bool(f.get(s)))
            signals["tracking_pixel"] += int(f["n_pixels"] > 0)
            signals["style_junk"] += int(f["style_junk_tokens"] > 50)
            signals["onmicrosoft_sender"] += int(str(f["from_domain"]).endswith(".onmicrosoft.com"))
            ev = se.event_from_bytes(raw)
            hits = [r for r, rule in sigma.items() if se.matches(rule, ev)]
            if yr is not None:
                hits += [m.rule for m in yr.match(data=raw, timeout=30)]
            for h in hits:
                rule_hits[h] += 1
                if a.review:
                    private_rows.append({"rule": h, "sender_domain": f["from_domain"], "dmarc": f["dmarc"]})
    finally:
        if tmp.exists():
            tmp.unlink()

    def pct(c):
        return {k: {"count": v, "pct": round(100 * v / max(n, 1), 2)} for k, v in sorted(c.items())}

    summary = {
        "messages": n, "parse_errors": errors,
        "note": "Aggregate counts from the analyst's own legitimate mail. No addresses, subjects or content.",
        "authentication": {k: pct(v) for k, v in auth.items()},
        "signals": pct(signals),
        "rule_hits_false_positive_candidates": pct(rule_hits),
        "rules_evaluated": sorted(sigma) + ([r.identifier for r in yr] if yr is not None else []),
    }
    json.dump(summary, open(a.out, "w"), indent=2)
    print(json.dumps({"messages": n, "rule_hits": dict(rule_hits)}, indent=2))
    print(f"-> {a.out}")
    if a.review:
        with open("baseline_hits_PRIVATE.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["rule", "sender_domain", "dmarc"])
            w.writeheader()
            w.writerows(private_rows)
        print("-> baseline_hits_PRIVATE.csv  (private: review locally, do not commit)")


if __name__ == "__main__":
    main()
