# The real-world problem, and where this project goes next

## The problem

Most email defences lean on two things: **authentication verdicts** (block or quarantine when SPF/DKIM/DMARC *fail*) and **detonation** (open the URLs and attachments in a sandbox). This project measured how much phishing slips past both. In 12,864 real honeypot phish ([research/RESULTS.md](research/RESULTS.md)):

- **64.6% show no authentication failure at all**, and `dmarc=fail` dropped from 26% of phish (2022) to 0.6% (2026).
- **40% of 2026 phish came from free Microsoft 365 tenant domains.** That mail is Microsoft-hosted and doesn't "fail" DMARC.
- **6.6% carry no URL and no attachment.** The payload is a reply, a phone call or a conversation, so there is nothing to detonate. These are the openers for reply-harvesting, advance-fee and business-email-compromise attacks, which are often the most expensive.

Who feels this most:
- **Small and mid-size organisations** that rely on default gateway policies and have no SOC to hunt.
- **SOC and MSSP teams** whose rules were written for "fail" and "malicious URL".
- **End users**, who are told to "check the link". These emails have none.

## What this project already gives a defender

1. **Evidence.** Measured, reproducible numbers on where fail-based and detonation-based detection go blind.
2. **Drop-in detections.** 5 Sigma rules for gateway logs and 4 YARA rules for raw `.eml` or spool scanning. Each is tuned on the corpus and has a measured hit count, with 0 hits on 4,150 historical and 2,285 modern legitimate messages.
3. **A tested process.** Every rule change is checked against labelled mail (`tests/`, `tools/sigma_eval.py`) before it ships. Running the rules against the corpus caught two real rule bugs that single-sample testing would have missed.
4. **A triage tool.** `triage_eml.py` explains *why* an email is suspicious in plain lines an analyst can paste into a ticket.

## Next steps (ordered by impact per effort)

| # | Idea | Why it matters | Effort |
|---|---|---|---|
| 1 | **Close the DMARC-pass gap with sender-relationship signals.** Flag a first-ever sender, or a Reply-To never seen before in the organisation, *combined with* reply-lure language | 353 of the 435 link-less phish that nothing catches pass DMARC. Header rules can't reach them; "who has this person talked to before" can | Medium. Needs mail-log history; prototype on Splunk/KQL with `first_seen` lookups |
| 2 | **Reported-phish triage bot.** Watch a "report phishing" mailbox, run `triage_eml.py` + YARA on each report, reply to the reporter with a verdict, and auto-hunt siblings (same kit fingerprint, same Reply-To) in the mail logs | This is the daily job of most SOC tier-1 analysts. It turns user reports into same-hour campaign hunts | Medium. Mail API + the existing engine |
| 3 | **Detection CI.** A GitHub Action (included: `.github/workflows/detections.yml`) runs the tests on every change. Extend it to re-run corpus precision/recall and fail the build if a rule regresses | It makes "detection-as-code" real: nobody merges a rule that silently stops firing | Low |
| 4 | **Campaign clustering at scale.** Fingerprint each message's HTML skeleton (tag structure with text stripped) plus header quirks, and cluster. This automates Finding 3 | It finds the whole campaign behind one reported email, as was done here by hand for 189 messages | Medium |
| 5 | **A modern benign baseline.** *Done for one inbox (2,285 messages, 0 Sigma hits; one YARA rule fixed). Next: a second, organisational mailbox.* Measure false-positive rates for the authentication clauses on modern legitimate mail. Options: your own mailbox export (aggregate numbers only, never published), or a newsletter corpus with full headers | The biggest open caveat in the results | Low–medium |
| 6 | **Small, explainable content model for reply lures** (advance-fee, "urgent help", callback scams), trained on the link-less subset and evaluated with the same harness | Covers the content side that headers can't | Medium–high |
| 7 | **Share it.** Submit the YARA rules to a community signature repository, publish the write-up as a blog post, and pitch the "fail is disappearing" result as a local BSides / OWASP chapter talk | Public review strengthens the rules, and a talk is strong interview material | Low |

## Interview framing (60 seconds)

> "I investigated one real phishing email, a Microsoft sign-in scare with no link and no attachment, where every button opens a reply to the attacker. Then I asked whether the lesson generalised, and ran my triage engine over all 12,864 emails in the public honeypot corpus. Only 5% fail DMARC, two-thirds don't fail any authentication check, and 40% of this year's phish came from free Microsoft 365 tenants. I found the original email was one of 189 in a year-long campaign, and I fingerprinted the sending kit across 522 messages. I wrote Sigma and YARA rules, tested them against phishing and benign corpora, and fixed two rule bugs the testing exposed. The template rule went from 81% to 100% recall with zero benign hits."
