# From one sample to 12,864: does the lesson generalise?

The single-sample investigation ([REPORT.md](../REPORT.md)) argued three things:
- authentication that "didn't fail" is not a pass,
- link-less phish are invisible to URL and attachment sandboxes,
- detections should key on the reply path.

This section tests those claims against the whole Phishing Pot collection. It also measures how the detections perform against phishing and benign mail.

**Data**

| Set | Source | Size | Notes |
|---|---|---|---|
| Phishing | [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) at commit `78be141545ed9e56eefb857808ac78e83eb81b81` (5 Nov 2026), `email/*.eml` | 12,864 messages | Honeypot mailboxes (Outlook/Exchange Online headers). Dated 2022–2026, plus 9 with forged or odd dates |
| Benign (historical) | SpamAssassin public corpus via the [stdlib-js/datasets-spam-assassin](https://github.com/stdlib-js/datasets-spam-assassin) mirror: easy_ham 1+2, hard_ham | 4,150 messages | 2002-era mail, many mailing lists. **No Authentication-Results headers** |
| Benign (modern) | The analyst's own Gmail inbox, Google Takeout export (Dec 2026), Spam/Trash excluded | 2,285 messages | Full Gmail authentication headers. **Only aggregate counts are published** ([baseline_modern_inbox.json](baseline_modern_inbox.json)) |

**Reproduce:** `tools/corpus_scan.py` (features), then `tools/evaluate_rules.py`, which rebuilds `per_message_rule_hits.csv`, `rule_eval.csv` and `coverage.csv` from the current rules. Per-message outputs are in this folder (`phish_features.csv`, `ham_features.csv`, `per_message_rule_hits.csv`, `yara_phish.csv`).

---

## Finding 1: "Fail-based" detection sees a shrinking slice of phishing

![trend](fig1_auth_fail_trend.png)

| DMARC result (all 12,864) | Messages | % |
|---|---:|---:|
| none | 7,198 | 56.0 |
| pass | 2,589 | 20.1 |
| bestguesspass (Microsoft) | 1,093 | 8.5 |
| permerror | 952 | 7.4 |
| **fail** | **680** | **5.3** |
| absent / temperror | 352 | 2.7 |

- **Only 5.3% of phishing carries `dmarc=fail`.** 28.6% pass outright or "best-guess pass".
- **64.6% (8,306 messages) show no SPF, DKIM or DMARC failure of any kind.** A rule that requires a failure cannot see them.
- **The trend is getting worse.** `dmarc=fail` fell from 26.1% of phish in 2022 to 0.6% in 2026. Outside tenant-domain campaigns, any authentication failure fell from 35.7% to 6.7%.
- **40.3% of 2026 phish came from free or trial Microsoft 365 tenant domains (`*.onmicrosoft.com`)**, up from under 4% in every earlier year. Those messages often fail SPF (2,404 of 2,510) but still score `dmarc=none`, because the tenant domain publishes no enforcing DMARC policy. A DMARC-keyed rule ignores them, and most are casino and "reward" lures with ordinary links.

**Takeaway:** treat `none`, `permerror`, `bestguesspass` and even `pass` as "not proven legitimate". Authentication tells you **who** sent the message, not **whether** it is safe.

## Finding 2: Link-less phish are a real class, and authentication barely touches them

845 messages (6.6%) have **no URL and no attachment**. Of those:
- 268 use `mailto:` call-to-action links (reply harvesting, like sample-10),
- 427 send replies to free webmail,
- 414 (49%) pass DMARC or best-guess pass.

![coverage](fig2_linkless_coverage.png)

| Approach | All phish | Link-less (845) | sample-10 campaign (189) |
|---|---:|---:|---:|
| `dmarc=fail` only | 680 | 66 | 2 |
| Any SPF/DKIM/DMARC failure | 4,558 | 127 | 4 |
| New header rules (5 Sigma, below) | 1,210 | 319 | **189** |
| Either | 5,352 | 406 | 189 |

No rule in the table fired on any of the 4,150 historical ham messages, or on any of the 2,285 modern legitimate messages, which carry full authentication headers (Finding 5).

**What is still missed:** 435 link-less phish match nothing. **353 of them pass DMARC.** They come from real Gmail accounts (133) or legitimate, likely compromised, business domains. No header rule can catch these. They need sender-relationship signals (first contact, never-seen Reply-To) or content analysis. That is the honest limit of this project, and the next thing to build (see [ROADMAP.md](../ROADMAP.md)). 57 of the 845 are re-forwards by the collector (From `…@pot`) and are noise.

## Finding 3: sample-10 was one email from a year-long, 189-message campaign

Fingerprint: the heading typo "sign.in" **and** the Content-Length values echoed in the pixel token.

| | |
|---|---|
| Messages | **189** direct deliveries (+7 forwards by the collector) |
| Active | 26 Feb 2023 → 14 Feb 2024 |
| From domains | 82, rotated (108 messages from `access-accsecurity[.]com` alone) |
| Reply-To | 22 attacker mailboxes on 9 domains. 154 messages reply to free webmail (e.g. `solutionteamrecognizd03[at]gmail[.]com`, 39 messages); the rest reply to lookalike domains (`secaccinfoacesseesp[.]com`, …) |
| Tracking-pixel hosts | 2 |
| Claimed "Russia/Moscow" sign-in IP | **`103.225.77[.]255` in all 189.** This independently confirms the report's conclusion that the IP is a reused prop |

The v1 template rule required a webmail Reply-To and caught **153/189**. **The v2 rule catches 189/189** with 0 benign hits.

## Finding 4: A sending-kit fingerprint, and From-header ambiguity as a broader signal

The From construction `Display Name ,_<address>` comes from **one kit**: 522 messages in 2023–2024. Besides "Microsoft account team" (180 messages), it impersonates Facebook, home and auto warranties, Hilton, Lowe's, Peacock and others. In 223 of those messages, the Content-Length values are also echoed in the tracking pixel.

More broadly, **980 phish (7.6%) and 0 ham** carry a From header that different parsers can read differently:

| Trick | Phish | Ham |
|---|---:|---:|
| Unquoted comma before the address (incl. the `,_<` kit) | 957 | 0 |
| Trailing-dot domain (`service@stayfriends.de.`) | 120 | 0 |
| Two angle-bracket addresses in one From | 31 | 0 |

Parser disagreement over the sender is the root of several authentication bypasses documented by Chen, Paxson and Jiang ([*Composition Kills*, USENIX Security 2020](https://www.usenix.org/conference/usenixsecurity20/presentation/chen-jianjun)).

A related trick, a display name that is itself an address on a different domain (`"Noreply@ledger.com" <x@tenant.onmicrosoft.com>`), appears in 351 phish and 10 ham. That's noisier, so it is not a rule here.

## Finding 5: Modern legitimate mail looks very different, and the rules stay quiet

The historical ham couldn't test the authentication clauses, so the rules were also run on a modern benign baseline: 2,285 messages from the analyst's own Gmail inbox (Takeout export). Only counts left the machine; `tools/benign_baseline.py` produces them.

| Signal | Phishing (12,864) | Modern legitimate (2,285) |
|---|---:|---:|
| DMARC pass | 20.1% (+8.5% best-guess) | **98.0%** |
| Any SPF/DKIM failure | — | 0.2% |
| Webmail Reply-To | 4.6% | **0%** |
| Ambiguous / malformed From | 7.6% | **0%** |
| Kit fingerprints (`,_<`, Content-Length + pixel, style junk) | 2–5% each | **0%** |
| Link-less (no URL, no attachment) | 6.6% | 4.9% |
| Hidden 1×1 tracking pixel | 53.2% | **68.1%** |
| Brand name in display name or subject, From domain not the brand's | 3.6% | 2.6% |

What this shows:
- **All 5 Sigma rules fired 0 times on 2,285 modern legitimate messages, authentication clauses included.** That is the false-positive measurement the historical set couldn't provide.
- **Tracking pixels are more common in legitimate mail than in phishing,** which is why the project never turns the pixel into a rule.
- **"No link" alone is not suspicious:** 4.9% of legitimate mail is link-less too. The link-less rules work because they pair it with the reply path.
- **Brand-in-display-name alone is too noisy (2.6% of legitimate mail).** Every brand rule here pairs it with a webmail Reply-To, a sign-in subject or a tenant domain.
- **One YARA rule needed a fix.** The style-junk rule fired on 17 legitimate messages (12 from one HR/payroll platform) because long `@import` font lists contain no `{`. The v2.2 fix brought that to 0 (see Detection results).

Caveat: this is one person's inbox of 2,285 messages, which is a single user's mix of banks, retailers, job platforms and newsletters. A clean result here makes a false-positive rate above roughly 0.13% per rule unlikely for similar mail (the rule of three: 3/2,285). It doesn't prove the rules are clean for an organisation's mail. Run `tools/benign_baseline.py` on a sample of your own mail before deploying.

## Correction to the single-sample report

The report inferred that sample-10's `dmarc=permerror` might come from its malformed From header. **The corpus says no.** `access-accsecurity[.]com` gives `permerror` in 101 of its messages, while other kit domains sending the identical malformed header get `dmarc=none`. The permerror follows the domain (most likely a broken DMARC record), not the header. REPORT.md is updated.

## Detection results

| Rule | Type | Level | Phish hits | Historical ham | Modern inbox |
|---|---|---|---:|---:|---:|
| `ms_unusual_signin_reply_diversion` (v2) | Sigma | high | 189 | 0 | 0 |
| `brand_display_name_webmail_reply_to` | Sigma | medium | 160 | 0 | 0 |
| `reply_to_webmail_without_dmarc_pass` | Sigma | medium | 381 | 0 | 0 |
| `from_header_ambiguity` | Sigma | medium | 980 | 0 | 0 |
| `onmicrosoft_tenant_brand_display` | Sigma | low | 26 | 0 | 0 |
| `EML_StyleBlock_HashBusting_Junk` (v2.2) | YARA | — | 235 | 0 | 0 |
| `EML_Kit_ContentLength_Header_With_Track_Pixel` | YARA | — | 384 | 0 | 0 |
| `EML_Kit_From_Comma_Underscore` | YARA | — | 521 | 0 | 0 |
| `EML_MailtoOnly_Brand_Alert` | YARA | — | 189 | 0 | 0 |

Three false-positive and recall problems were found by running against real mail. The first two came from the phishing corpus; the third came from the modern inbox (Finding 5). The first two have regression tests (`tests/test_detections.py`, 42 checks):
1. **v1 template rule recall 81%.** It required a webmail Reply-To, and 36 siblings reply to lookalike domains.
2. **The tenant rule fired on 2,611 messages instead of 26.** Sigma `contains: 'Microsoft'` also matched the address `x@tenant.onMICROSOFT.com`. The fix anchors the brand before `<`.
3. **The YARA style-junk rule fired on 17 legitimate emails** (a payroll/HR platform template and three others). Their `<style>` blocks open with a long list of `@import url(...)` font imports, which contain no `{`. v2.2 also excludes `;` and `:`: 0 legitimate hits, and phishing hits drop from 244 to 235.

## Limitations

- **One collector.** Phishing Pot is a few honeypot mailboxes behind Exchange Online. Rates describe this collection, not "all phishing". The 2026 tenant-domain spike may partly reflect what reached these mailboxes.
- **Benign baselines are small.** The historical set has no authentication headers. The modern set is one person's inbox (2,285 messages), which bounds per-rule false-positive rates at about 0.13% for similar mail, not for every organisation.
- **Parsing is heuristic.** Domain comparison uses a simple registrable-domain guess, not the Public Suffix List. URL extraction is regex-based. Image-only and QR-code lures count as "link-less" only if they carry no `href`.
- **YARA reads raw bytes.** Bodies encoded as base64 or quoted-printable are not decoded, so YARA counts run slightly below the Python counts (244 vs 261 for the style-block junk).
- **Filenames are not stable.** `sample-10.eml` at the latest commit is a different email (July 2026). The original sample is `sample-2.eml` there, matched by hash. Always cite a sample by commit plus SHA-256.
