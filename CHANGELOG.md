# Changelog

## v2.3 — 4 Dec 2026
- MIT `LICENSE` (third-party sample and corpus data excluded); the YARA header now says MIT instead of DRL 1.1.
- `tools/evaluate_rules.py` rebuilds `per_message_rule_hits.csv`, `rule_eval.csv` and `coverage.csv` from the current rules. The previous CSVs predated the tenant-rule fix and still showed 2,611 hits for it (now 26), and the old style-junk count.
- Screenshots A–D3 captured (`evidence/screenshots/`): offline render, Google header analyser, annotated mailto targets, and own VirusTotal lookups. The pixel domain is now 10/92 (was 9/91 in October); the sender domains are 0/92.

## v2.2 — 3 Dec 2026: modern benign baseline
- Ran `benign_baseline.py` on the author's Gmail inbox (2,285 messages; aggregate counts only, in `research/baseline_modern_inbox.json`).
- All 5 Sigma rules: 0 hits. YARA `EML_StyleBlock_HashBusting_Junk` hit 17 legitimate emails (long `@import` font lists); fixed by also excluding `;` and `:`. Now 0 legitimate hits, and phishing hits go from 244 to 235.
- RESULTS.md: Finding 5 (modern legitimate vs phishing signal rates), updated detection table and limitations.

## v2.1 — 3 Dec 2026
- `tools/benign_baseline.py`: false-positive measurement on your own mailbox (Takeout `.mbox` or `.eml` folder). Writes an aggregate-only summary; an optional private review file is git-ignored.

## v2 — 3 Dec 2026: corpus study
- Ran the triage engine over 12,864 Phishing Pot emails and 4,150 SpamAssassin ham → `research/RESULTS.md`, two charts, per-message CSVs.
- New tools: `corpus_scan.py`, `sigma_eval.py` (offline Sigma evaluator with `contains`, `re` and exact match), `yara_scan.py`.
- Sigma: template rule v2 (recall 153 → 189 of 189). New rules: `reply_to_webmail_without_dmarc_pass`, `from_header_ambiguity`, `onmicrosoft_tenant_brand_display`.
- New YARA rules: CSS-free `<style>` junk, Content-Length + `/track/` pixel, the `,_<` From kit, mailto-only security alerts.
- Tests: 6 → 42 checks, including regression cases for two bugs found by the corpus run (the v1 lookalike-Reply-To miss, and `contains 'Microsoft'` matching `onmicrosoft.com` addresses).
- `triage_eml.py`: From-ambiguity signals, tenant-domain signal, a "nothing failed" note on authentication, and full defanging of the signal lines.
- REPORT.md corrections: the `permerror` cause is the domain, not the malformed header; the sign-in IP is confirmed as a prop across all 189 campaign emails; a note on sample filenames being reused by the collection.
- Added ROADMAP.md, a CI workflow, and `.gitattributes` to keep the sample's CRLF bytes (and so its hash) intact.

## v1 — 3 Dec 2026: single-sample investigation
- REPORT.md, `triage_eml.py`, 2 Sigma rules, Splunk searches, IOCs, evidence.
- Corrections to the first draft: verbatim malformed From, Content-Length headers attributed to the sending kit, word salad located inside `<style>`, MITRE T1036.005 → T1656, Splunk display-name and `split()` bugs.
