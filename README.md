# Nothing Failed

**Phishing that passes, or never fails, email authentication: one investigation, 12,864 emails, tested detections.**

This project starts with an end-to-end investigation of one real honeypot-captured phish. It then tests the lessons against the entire public [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) collection and ships detections tuned and measured on that data.

![Authentication failures are disappearing from phishing](research/fig1_auth_fail_trend.png)

## Headline results

- **Only 5.3% of 12,864 real phish carry `dmarc=fail`. 64.6% fail no SPF, DKIM or DMARC check at all.** `dmarc=fail` fell from 26% of phish in 2022 to 0.6% in 2026.
- **40% of 2026 phish were sent from free Microsoft 365 tenant domains** (`*.onmicrosoft.com`), up from under 4% in earlier years.
- **845 phish have no link and no attachment.** URL and attachment sandboxes see nothing. Authentication-failure rules flag 15% of them; adding the reply-path rules here raises that to 48%, and those rules fire on 0 of 6,435 legitimate messages (historical and modern).
- **The investigated email was one of 189 in a year-long campaign** (Feb 2023 – Feb 2024), all claiming the same fake "Russia/Moscow" IP. Its sending kit was fingerprinted across **522 messages** impersonating Microsoft, Facebook, warranty firms and retailers.
- **The rules stay quiet on real modern mail: all 5 Sigma rules fire 0 times on 2,285 legitimate messages** (the author's own inbox, aggregate counts only). That mail passes DMARC 98% of the time, against 29% for the phish.
- **Testing against real mail caught three rule problems.** The template rule went from 81% to **100% recall** (189/189). A tenant rule that fired on 2,611 messages now fires on the 26 true brand impersonations. A YARA rule that fired on 17 legitimate HR/payroll emails now fires on 0.

## The original case: sample-10.eml

Verdict: **confirmed phishing.** It's a Microsoft "unusual sign-in" scare where every button, even "unsubscribe", opens a pre-addressed reply to the attacker's Gmail. Authentication is `none` / `none` / `permerror` (not `fail`), the From header is deliberately malformed, a hidden pixel tracks opens, and 1,008 junk words sit inside a CSS-free `<style>` block to poison spam filters. **[REPORT.md](REPORT.md)** has the full forensics.

## What's in the repo

```
REPORT.md              single-sample investigation (header forensics, lure, links, reputation, IOCs, MITRE)
research/RESULTS.md    corpus study: 4 findings, detection results, limitations (+ per-message CSVs, charts)
ROADMAP.md             the real-world problem and what to build next
detections/sigma/      5 Sigma rules (gateway logs), corpus-tuned
detections/yara/       4 YARA rules (raw .eml / MTA spool), kit fingerprints
detections/splunk/     behavioural search, IOC hunts (incl. "who replied to the attacker"), Sigma conversion
tools/triage_eml.py    explainable single-email triage (stdlib only, offline, defanged output)
tools/corpus_scan.py   batch feature extraction over a folder of .eml files
tools/sigma_eval.py    offline Sigma evaluator used by tests and the corpus study
tools/yara_scan.py     batch YARA scanning
tools/evaluate_rules.py   rebuilds every rule-result CSV in research/ from the current rules
tools/benign_baseline.py  false-positive check on your own mailbox (.mbox / .eml), aggregate-only output
tests/                 42 rule checks incl. regression cases; runs in CI (.github/workflows)
evidence/              header dump, decoded body (.txt), triage output, test results
sample/sample-10.eml   the sample (SHA-256 4fbf4c3d…0783a)
iocs.csv               IOCs with role, confidence and handling notes
```

## Reproduce

```bash
sha256sum sample/sample-10.eml                    # 4fbf4c3d80aba156c59004c12c83ff53dd64c9cf7b7a6029e98fe1da0760783a
python3 -I tools/triage_eml.py sample/sample-10.eml
pip install pyyaml yara-python && python3 -I tests/test_detections.py      # 42/42

# corpus study (about 1.5 GB; ~40 s on 2 cores)
git clone --depth 1 --filter=blob:none --sparse https://github.com/rf-peixoto/phishing_pot.git pp
cd pp && git sparse-checkout set email && git checkout 78be141545ed9e56eefb857808ac78e83eb81b81 2>/dev/null; cd ..
python3 -I tools/corpus_scan.py pp/email phish_features.csv
python3 -I tools/yara_scan.py detections/yara/phishing_kit_hash_busting.yar pp/email
python3 -I tools/evaluate_rules.py pp/email <ham_dir> phish_features.csv ham_features.csv   # rebuilds research/*.csv
```

### Measure false positives on your own mail (aggregate only)

1. Google Takeout → *Mail* → choose labels (e.g. Inbox) → export. You get an `.mbox`.
2. `python3 -I tools/benign_baseline.py path/to/Inbox.mbox` writes `baseline_summary.json`. It holds counts only, with no addresses, subjects or content, so it's safe to commit.
3. Optional: `--review` also writes `baseline_hits_PRIVATE.csv` (rule and sender domain per hit) so you can check each hit locally. It's git-ignored.

Spam and Trash labels are skipped by default.

The tools never fetch, render or execute email content. The two rendered screenshots were made offline with JavaScript off and every network request blocked.

## Safety

- The samples come from a public honeypot collection. Recipients are anonymised, and no real victim is involved.
- `REPORT.md`, `research/RESULTS.md` and the triage output are **defanged**. `sample/`, `evidence/headers.txt`, `evidence/body.html.txt`, `iocs.csv`, the `research/*.csv` files and `detections/` contain **raw** indicators on purpose. Don't open the sample in a mail client.

## License

MIT for the code, rules and write-ups (see [LICENSE](LICENSE)). The sample and corpus-derived data remain under their sources' terms.

## Credits

Samples: [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot). Benign baseline: SpamAssassin public corpus via [stdlib-js/datasets-spam-assassin](https://github.com/stdlib-js/datasets-spam-assassin). Prior analysis of the same sample: [abdellahbayar/phishing-email-investigation](https://github.com/abdellahbayar/phishing-email-investigation). From-header ambiguity background: Chen, Paxson and Jiang, *Composition Kills* (USENIX Security 2020).

Author: Sai Vivek Rangaraju
