# Phishing Email Investigation — "Microsoft account unusual sign-in activity"

| | |
|---|---|
| **Analyst** | Sai Vivek Rangaraju |
| **Date of analysis** | 3 December 2026 |
| **Sample** | Phishing Pot `sample-10.eml` — Microsoft brand impersonation, reply-based phish |
| **Verdict** | **CONFIRMED PHISHING** — Microsoft impersonation with Reply-To diversion and open tracking |
| **Sample source** | https://github.com/rf-peixoto/phishing_pot/blob/097878eab3043ced70fde2ce0fb3b660fb58717e/email/sample-10.eml. Cite by commit + hash: the collection reuses filenames, and at commit `78be1415` (Nov 2026) `sample-10.eml` is a different email; this one is `sample-2.eml` there |
| **SHA-256** | `4fbf4c3d80aba156c59004c12c83ff53dd64c9cf7b7a6029e98fe1da0760783a` (re-computed after download; matches the published hash) |
| **Prior analysis** | https://github.com/abdellahbayar/phishing-email-investigation (Investigation.md, 5 Oct 2026). My findings come from the raw `.eml`. Where they overlap, they agree with that analysis. Where this report goes further (the malformed From header, the `<style>`-hidden word salad, the Content-Length/pixel-token link, tested detections), it says so. |

> **Safety note.** Every attacker-controlled indicator is defanged (`hxxp`, `[.]`, `[at]`). The GitHub links are left live because they point to public research collections. The exception is `detections/`: Splunk and Sigma content uses raw values because detections need exact strings. No link in the sample was visited and nothing was executed. Analysis used the raw text; screenshots A and C come from an offline render with JavaScript off and all network requests blocked.

**Reproduce every machine-checkable finding below:** `python3 -I tools/triage_eml.py sample/sample-10.eml` (output saved in `evidence/triage_output.txt`).

---

## 1. Objective

Investigate a real, publicly documented phishing email end to end: header forensics, sender authentication, body and lure analysis, link and tracking analysis, and reputation checks. The investigation answers three questions with evidence:

1. Is this message phishing, and what proves it?
2. What does the attacker want the recipient to do?
3. What detection catches this message, and others built from the same template, at the mail gateway?

The sample is a widely reported campaign template: the same wording and claimed sign-in IP appear in victim reports from 2022–2024. It was captured by a honeypot, not taken from a real inbox, and the recipient is anonymised as `phishing@pot`. That makes it safe to publish.

## 2. Tools

| Tool / resource | Used for |
|---|---|
| `tools/triage_eml.py` (Python 3, standard library only, written for this project) | Header order, Received chain, auth results, MIME structure, link/image extraction, hidden-content detection, timestamp gap, signal summary |
| `sha256sum` | Verifying the sample against the published hash |
| `sigma-cli` 4.1 + `pysigma-backend-splunk` | Linting the Sigma rules and converting them to SPL |
| `tests/test_detections.py`, `tools/sigma_eval.py` | 42 rule checks against the real sample, benign look-alikes and regression cases |
| `tools/corpus_scan.py`, `tools/yara_scan.py`, `yara-python` | Corpus study: 12,864 Phishing Pot messages and 4,150 SpamAssassin ham ([research/RESULTS.md](research/RESULTS.md)) |
| VirusTotal domain reports (own lookups, 4 Dec 2026; earlier capture of 5 Oct 2026 from the prior investigation for comparison) | Reputation of the three domains |
| AbuseIPDB and CleanTalk public pages (checked 3 Dec 2026) | Reputation and geolocation of the claimed sign-in IP |
| Microsoft Q&A and George Mason University phishing-alert pages | Showing the template has circulated since 2022 |
| MITRE ATT&CK | Technique mapping |

## 3. Investigation

### Step 1 — Confirm the sample is authentic

`sample-10.eml` (25,597 bytes) was downloaded from Phishing Pot at the pinned commit. Its SHA-256 `4fbf4c3d…0783a` exactly matches the hash published by the prior investigation, so the file is unaltered.

### Step 2 — Headers top to bottom, Received chain bottom to top

| Field | Value (verbatim, defanged) |
|---|---|
| From | `Microsoft account team ,_<no-reply[at]access-accsecurity[.]com>` |
| Subject | `Microsoft account unusual signin activity` |
| To | `phishing@pot` (anonymised) |
| Date | `Fri, 8 Sep 2023 05:47:04 +0000` |
| Reply-To | `sotrecognizd[at]gmail[.]com` |
| Return-Path | `bounce[at]thcultarfdes[.]co[.]uk` |
| Message-ID | `<032672b4-77ca-42f8-a036-9711e91bd1f3@DB8EUR06FT032.eop-eur06.prod.protection.outlook.com>` |
| Content-Type | `text/html; charset="UTF-8"`, single part, no attachments |
| Importance / X-Priority / X-Message-Flag | `high` / `1` / `Flag` |

**The From header is malformed.** It is not a quoted display name. It is `Microsoft account team ,_<address>`, with a stray comma and underscore in front of the angle brackets. An RFC 5322 parser reads the comma as an address-list separator. Python's `getaddresses()`, for example, returns two "addresses", the first being just `Microsoft`. Mail clients are lenient and show "Microsoft account team". The corpus study found the same `,_<` construction in 522 messages from one sending kit ([research/RESULTS.md](research/RESULTS.md), Finding 4).

*(Correction: the first version of this report suggested the malformed header caused the `dmarc=permerror` below. The corpus disproves that. Other kit domains with the identical header get `dmarc=none`, while `access-accsecurity[.]com` gives `permerror` in 101 messages. The permerror follows the domain, most likely a broken DMARC record.)*

**Three domains do three jobs.** The display name says Microsoft, the From address is `access-accsecurity[.]com`, the envelope sender is `thcultarfdes[.]co[.]uk`, and replies go to Gmail. A genuine Microsoft account alert comes from `accountprotection.microsoft.com`, and its From and envelope sender authenticate as Microsoft.

**Received chain, origin first:**

1. `thcultarfdes[.]co[.]uk (89.144.44[.]2)` → `DB8EUR06FT032.mail.protection.outlook.com`, 05:47:04 UTC. **This is the only external hop.** The attacker's sending host hands off to Exchange Online Protection here.
2. `DB8EUR06FT032.eop-eur06.prod.protection.outlook.com` → `DB8P191CA0014.outlook.office365.com`, 05:47:04
3. `DB8P191CA0014.EURP191.PROD.OUTLOOK.COM` → `SJ0PR19MB6679.namprd19.prod.outlook.com`, 05:47:04
4. `SJ0PR19MB6679.namprd19.prod.outlook.com (::1)` → `MN0PR19MB6312.namprd19.prod.outlook.com` (HTTPS), 05:47:06

Transit took about 2 seconds (`X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.11`). Everything after hop 1 is Microsoft infrastructure. Hop 1 is the hop that matters, and it is an unauthenticated host with no relationship to Microsoft.

**Other headers:**

- `X-Sender-IP: 89.144.44[.]2` matches the external hop.
- `X-SID-PRA: NO-REPLY@ACCESS-ACCSECURITY[.]COM`, `X-SID-Result: NONE`, `X-MS-Exchange-Organization-AuthAs: Anonymous`: the sender was not authenticated as anyone.
- `X-MS-Exchange-Organization-SCL: 5`, `X-Microsoft-Antispam: BCL:6`, `X-MS-Exchange-Organization-PCL: 2`.
- `X-Microsoft-Antispam-Mailbox-Delivery: wl:1;pcwl:1;…;dest:I;OFR:TrustedSenderList`. Despite SCL 5, the message went to the **inbox** (`dest:I`), and the header records an allow-list hit (`wl:1`, `pcwl:1`, `OFR:TrustedSenderList`). *(Inference: the honeypot mailbox probably allow-listed senders so it could collect samples. The header records the override but not why it existed.)*
- **Two `Content-Length` headers, `18708448` and `1821750`.** These came from the sender, not from the honeypot. They sit among the original message's 12 top-level headers (`X-IncomingHeaderCount: 12`), and both numbers reappear in the tracking-pixel token (Step 6). The sending kit generated them per message, probably as junk values that make each copy unique. *(This corrects the first draft, which called them collection artefacts.)*

### Step 3 — Sender authentication

```
Authentication-Results: spf=none (sender IP is 89.144.44[.]2) smtp.mailfrom=thcultarfdes[.]co[.]uk;
  dkim=none (message not signed) header.d=none;
  dmarc=permerror action=none header.from=access-accsecurity[.]com;
Received-SPF: None (protection.outlook.com: thcultarfdes[.]co[.]uk does not designate permitted sender hosts)
```

| Check | Result | Meaning |
|---|---|---|
| SPF | `none` | The envelope domain publishes no SPF policy covering `89.144.44[.]2` |
| DKIM | `none` | The message is not signed |
| DMARC | `permerror`, `action=none` | Permanent evaluation error for `header.from=access-accsecurity[.]com`, so no policy was applied. The corpus shows this follows the domain, not the header (see the correction in Step 2) |

**This is the main lesson of the sample: the results are `none` and `permerror`, not `fail`.** "Nothing failed" is not the same as "legitimate". Missing authentication proves nothing either way. The proof is the identity mismatch (Step 2), the reply diversion (Step 5) and the fabricated event (Steps 4 and 7). Sending from a throwaway domain with no SPF, DKIM or DMARC is a deliberate choice. Spoofing `microsoft.com` directly would be stopped by Microsoft's `p=reject` DMARC policy, so the attacker lets the display name do the impersonating.

### Step 4 — The lure

The HTML copies a genuine Microsoft account alert: Segoe UI, Microsoft blue `#2672ec`, and a sign-in details table. The rendered text:

> Microsoft account · **Unusual sign.in activity** · We detected something unusual about a recent sign-in to the Microsoft account phishing@pot. · Sign-in details — Country/region: **Russia/Moscow** · IP address: **103.225.77[.]255** · Date: **Fri, 08 Sep 2023 05:46:57 +0000** · Platform: Windows 10 · Browser: Firefox · A user from Russia/Moscow just logged into your account from a new device, If this wasn't you, please report the user. If this was you, we'll trust similar activity in the future. · **[Report The User]** · To opt out or change where you receive security notifications, click here. · Thanks, The Microsoft account team

The social-engineering levers are **fear and urgency** (a login from Russia, with one way to act), **authority** (Microsoft's styling and alert format), and **false precision** (a country, IP, timestamp, OS and browser make an invented event feel verified).

Tells the attacker left behind:

- **"sign.in"** in the heading, with a period. The same typo appears in victim reports of this template from 2023.
- **The claimed sign-in is 7 seconds before the message's own `Date` header** (05:46:57 vs 05:47:04). *(Inference: a real alert pipeline has processing latency. A 7-second gap fits a timestamp generated at send time.)*

### Step 5 — Links, extracted without clicking

The message has no web links. All three anchors are `mailto:` links to the same Gmail address:

| # | Anchor (`id`) | Visible text | Destination (defanged) |
|---|---|---|---|
| 1 | `iAccount` | the recipient's own address | `mailto:sotrecognizd[at]gmail[.]com?&cc=sotrecognizd[at]gmail[.]com&Subject=Report+The+User` |
| 2 | `i11` | **Report The User** (main button) | `mailto:sotrecognizd[at]gmail[.]com?&cc=sotrecognizd[at]gmail[.]com&subject=unusual signin activity&body=Report The User` |
| 3 | `iLink5` | click here (opt-out) | `mailto:sotrecognizd[at]gmail[.]com?&cc=sotrecognizd[at]gmail[.]com&Subject=Unsubscribe+me` |

**This is the key finding: the payload is the reply.** There is no fake login page, no credential form and no attachment. Every clickable element opens a pre-addressed draft to the attacker, including the "unsubscribe" link, which catches people trying to opt out. A reply confirms a live, monitored mailbox and opens a thread with a frightened user. Follow-ups in this campaign family move to credential or payment theft, and some variants add a callback phone number. Link scanners and sandboxes see nothing, because there is no URL to detonate and no file to run. Detection has to work on headers and reply diversion.

### Step 6 — Tracking pixel and hidden word salad

**Tracking pixel.** The only image:

```
<img alt="" src="hxxp://thebandalisty[.]com/track/o43062rdzGz18708448Gdrw1821750fYo33632dSjh176" width="1px" height="1px" style="visibility:hidden">
```

It is a hidden 1×1 image served over plain HTTP with a per-message token. Loading it tells the attacker the email was opened, and when. The token contains `18708448` and `1821750`, the same values as the two `Content-Length` headers, which ties the headers and the pixel to one generation run of the sending kit. The pixel host is the only domain in the sample with a bad reputation (Step 7).

**Word salad: 1,008 tokens hidden inside a `<style>` element.** After the sign-off, the HTML has a `<style type="text/css">` block containing no CSS at all, only random multilingual words and hex fragments (`nergie b326, tweeting pbt85voo_pm, detecting, cacher bec4 plea, bfba robuste, …`). Browsers and mail clients do not render text in a `<style>` element, so the recipient never sees it. Content filters that tokenise the raw HTML do see it. This is Bayesian poisoning plus hash-busting: random tokens dilute the lure's spam score and make every copy unique. It also gives a content-detection opportunity: **a `<style>` block with no `{`** is an unusual, cheap signal (`triage_eml.py` flags it).

### Step 7 — Reputation

**Domains** (VirusTotal domain lookups by the analyst, 4 Dec 2026, screenshots D–D3. A lookup reads VirusTotal's records and does not contact the domain):

| Domain | Role | VT |
|---|---|---|
| `access-accsecurity[.]com` | From domain | 0/92 |
| `thcultarfdes[.]co[.]uk` | Envelope sender | 0/92 |
| `thebandalisty[.]com` | Tracking-pixel host | **10/92** (8 Phishing, 2 Malicious; ESET Suspicious, not counted). It was 9/91 on 5 Oct 2026 in the prior investigation |

Caveats: 0/92 does not mean safe, and 2026 scores say nothing about reputation in September 2023. No public urlscan.io result for the pixel domain was found on 3 Dec 2026.

**Claimed sign-in IP `103.225.77[.]255`** (AbuseIPDB and CleanTalk, checked by the analyst 3 Dec 2026):

- AbuseIPDB: 41 reports from 17 reporters. Confidence score 0%. The score has decayed because the newest report is about two years old, not because the reports were wrong.
- ISP Adsizzler Media Pvt Ltd (APNIC netname `ADSIZZLER`). Geolocates to **India (New Delhi), not Russia**.
- CleanTalk: last activity 4 Feb 2024, not currently blacklisted.
- The AbuseIPDB comments describe this template: a Microsoft scare email claiming a Russian login from an IP that is actually Indian. One reporter pasted the same body with a 20 Aug 2023 date.
- A Microsoft Q&A thread from November 2022 has identical wording and the same IP. A volunteer moderator called it a common phishing message and advised checking sign-in activity at account.microsoft.com. George Mason University published an alert for the same template in January 2023. Its variant added a callback number; this sample has none.

**Conclusion: the "Russia/Moscow" sign-in is fabricated three times over.** The IP is Indian; its abuse history consists of reports of this scam; and every one of the 189 campaign emails found in the corpus (Feb 2023 – Feb 2024) claims the same IP. It is a prop, not an event.

### Step 8 — Attachments

There are none: a single-part `text/html` body. The only external resource is the pixel.

### Step 9 — Targeting and goal

**Target:** any Microsoft account holder, at bulk scale. The template is generic, unrelated victims reported it from 2022 to 2024, and this copy hit a honeypot trap address. It is not spear-phishing.

**Goal, in order:** (1) the open fires the pixel and confirms a live mailbox; (2) any click opens a draft to the attacker's Gmail and starts a conversation; (3) follow-ups extract credentials or money under the pretext of "securing" the account.

## 4. Evidence

No screenshots were fabricated. For header forensics the raw text is the primary evidence, because a rendered email hides the headers, the `mailto:` targets, the pixel and the `<style>` block.

| # | Evidence | Location |
|---|---|---|
| E1 | Raw sample (25,597 bytes, SHA-256 verified) | `sample/sample-10.eml` |
| E2 | Decoded HTML body (15,259 characters) | `evidence/body.html.txt` (`.txt` so it never renders) |
| E3 | Full header dump in order | `evidence/headers.txt` |
| E4 | Triage script output (defanged) and JSON | `evidence/triage_output.txt`, `evidence/findings.json` |
| E5 | Detection test results | `evidence/detection_tests.txt` |
| E6 | Screenshots A–D3 (below) | `evidence/screenshots/`, captions in `evidence/screenshots/README.md` |
| E7 | AbuseIPDB, `103.225.77[.]255` | `abuseipdb.com/check/103.225.77.255` (checked 3 Dec 2026) |

Screenshots (`evidence/screenshots/`, all captured 4 Dec 2026):

| | Screenshot | What it shows |
|---|---|---|
| A | `A-rendered-email.png` | The email as a recipient sees it. Rendered offline in headless Chrome with JavaScript off and every network request aborted; the only request attempted was the tracking pixel, and it was blocked. |
| B | `B-header-analyser.png` | Google Admin Toolbox Messageheader independently reports SPF `none`, DKIM `none`, DMARC `permerror`. Its hop table parses only one of the four Received hops; the full chain is in Step 2. |
| C | `C-mailto-targets.png` | All three clickable elements outlined and numbered, with each real `mailto:` target read from the `href` attribute (no link opened). |
| D | `D-virustotal-thebandalisty.png` | Own VirusTotal lookup of the pixel domain: 10/92. |
| D2, D3 | `D2-virustotal-access-accsecurity.png`, `D3-virustotal-thcultarfdes.png` | Own lookups of the two sender domains: 0/92 each. |

For B, the headers were pasted without several Microsoft-internal diagnostic headers (`X-Microsoft-Antispam-Message-Info` and similar encoded blobs); nothing the analyser reports depends on them.

## 5. Detections

All detection content is in `detections/` and tested in `tests/test_detections.py`.

### Sigma (v2, tuned on the corpus)

| Rule | Level | Logic | Corpus result |
|---|---|---|---|
| `ms_unusual_signin_reply_diversion.yml` | high | From contains "Microsoft" **and** subject imitates a sign-in alert **and** a Reply-To exists **and** DMARC is none/fail/permerror/temperror, **except** DMARC pass | 189/189 campaign emails, 0 ham (v1 required a webmail Reply-To and caught 153) |
| `brand_display_name_webmail_reply_to.yml` | medium | Major brand in From **and** free-webmail Reply-To, **except** DMARC pass | 160 phish, 0 ham |
| `reply_to_webmail_without_dmarc_pass.yml` | medium | Brand-agnostic reply path: webmail Reply-To, no DMARC pass, From not itself webmail | 381 phish, 0 ham |
| `from_header_ambiguity.yml` | medium | Unquoted comma before the address, two addresses, or trailing-dot domain | 980 phish, 0 ham |
| `onmicrosoft_tenant_brand_display.yml` | low | Default M365 tenant domain with a brand in the *display name* | 26 phish, 0 ham |

Plus 4 YARA rules for raw `.eml` files (`detections/yara/`) covering the body-level kit fingerprints: the CSS-free `<style>` junk, the Content-Length + `/track/` pixel, the `,_<` From, and mailto-only security alerts.

All Sigma rules pass `sigma check` and convert with `sigma convert -t splunk`. `tests/test_detections.py` runs 42 checks against the real sample, benign look-alikes (a genuine Microsoft alert, a mailing list, personal webmail), template variants, and regression cases for the two bugs the corpus exposed.

Design notes:

- Authentication is keyed on **DMARC not passing**, not on `spf=none`. Plenty of legitimate mail has `spf=none` on some hop, but DMARC is the check that ties authentication to the visible From domain. A rule that only matched `fail` would miss this sample, and 94.7% of the corpus.
- The `dmarc=pass` filter is what keeps genuine Microsoft alerts out.
- Sigma `contains` matches the whole From header, address included. `contains: 'Microsoft'` therefore fires on every `*.onmicrosoft.com` sender, so brand checks that must look only at the display name use a regex anchored before `<`.

### Splunk

- `reply_diversion_brand_impersonation.spl` is the behavioural search. It matches the brand in the **display name** (the sender address in this sample contains no "microsoft"), extracts domains with `rex` (splitting on `@` leaves a trailing `>`), requires DMARC ≠ pass and Reply-To domain ≠ From domain, and ranks webmail Reply-To first.
- `ioc_hunt.spl` holds three triage hunts: inbound mail from the sender infrastructure, **outbound mail to the attacker's Gmail (users who replied)**, and proxy/DNS hits on the pixel domain (users who opened the message with images on).
- Field-availability caveat: these searches need the Reply-To and Authentication-Results headers. Not every gateway logs them (Microsoft 365 message trace, for example, has no Reply-To), so check the sourcetype before relying on the search.

### MITRE ATT&CK

| Technique | ID | How it appears |
|---|---|---|
| Phishing | T1566 | Email lure impersonating a Microsoft security alert |
| Phishing for Information | T1598 | Reply harvesting: every `mailto:` starts a conversation used to extract information in follow-ups. The open-tracking pixel serves the same reconnaissance goal |
| Impersonation | T1656 | Display name "Microsoft account team" plus Microsoft fonts, colours and alert layout |

*Mapping note:* the first draft used T1036.005 (Masquerading: Match Legitimate Name or Location) and T1027 (Obfuscated Files or Information). T1036.005 covers renaming files and binaries on a host, so for brand impersonation in a message T1656 is the accurate technique. The `<style>`-hidden word salad is filter evasion, but T1027 is a stretch for it, so it is described in Step 6 and left out of the mapping.

## 6. Findings and recommendations

### Findings

1. **Confirmed phishing.** Microsoft is impersonated by display name and styling. The mail is sent from `access-accsecurity[.]com` via the unauthenticated host `thcultarfdes[.]co[.]uk (89.144.44[.]2)`, has no passing authentication (`none`/`none`/`permerror`), carries a malformed From header, and diverts replies to `sotrecognizd[at]gmail[.]com`.
2. **No link, no attachment: the reply is the payload.** All three anchors, including "unsubscribe", open a draft to the attacker.
3. **The sign-in never happened.** The "Russia/Moscow" IP is Indian, its abuse history is this scam, and the timestamp is 7 seconds before the message's own Date header. The heading also has the "sign.in" typo.
4. **It reached the inbox anyway.** SCL 5 / BCL 6 were overridden by an allow-list hit (`wl:1`, `OFR:TrustedSenderList`), so content filtering alone did not stop it.
5. **Only the pixel domain is flagged** (VT 10/92 on 4 Dec 2026; both sender domains 0/92). The proxy/DNS hunt on that domain finds the recipients who opened it.
6. **The sending kit leaves fingerprints:** 1,008 junk tokens inside a CSS-free `<style>` block, and per-message numbers repeated in the Content-Length headers and the pixel token. Both can be used in content rules.

### Recommendations

**For a recipient:** don't click anything in the message, unsubscribe included, and don't reply. Check real sign-in activity by typing account.microsoft.com yourself (Security → Sign-in activity). Report the message with the mail client's Report phishing button, then delete it. If images loaded, the attacker knows the mailbox is live, so watch for follow-ups.

**For the SOC / mail gateway:**

- Deploy the two Sigma rules or the behavioural SPL. Brand display name plus a webmail Reply-To plus DMARC ≠ pass is rare in legitimate mail.
- Run `ioc_hunt.spl`, especially the **outbound-to-attacker** hunt, to find users who already replied, and reach out to them first.
- Add a gateway rule for brand display names (e.g. "Microsoft account team") when the From domain does not belong to the brand.
- Review allow-list overrides (`OFR:TrustedSenderList`) for security-alert lookalikes.
- Consider quarantining unauthenticated mail that claims to be a security alert from a major brand.
- Treat `none`/`permerror` as a triage signal, not a pass.

### IOCs (defanged; machine-readable in `iocs.csv`)

| Indicator | Type | Role |
|---|---|---|
| `no-reply[at]access-accsecurity[.]com` | email | From address |
| `access-accsecurity[.]com` | domain | From domain (VT 0/92, validate before blocking) |
| `bounce[at]thcultarfdes[.]co[.]uk` | email | Envelope sender |
| `thcultarfdes[.]co[.]uk` | domain | Envelope domain (VT 0/92, validate before blocking) |
| `89.144.44[.]2` | ipv4 | Sending host (only external hop) |
| `sotrecognizd[at]gmail[.]com` | email | Reply-To and all three mailto targets |
| `hxxp://thebandalisty[.]com/track/o43062rdzGz18708448Gdrw1821750fYo33632dSjh176` | url | Hidden tracking pixel |
| `thebandalisty[.]com` | domain | Pixel host (VT 10/92) |
| `103.225.77[.]255` | ipv4 | Fabricated "sign-in" IP named in the body (prop, not attacker infrastructure; do not block on it) |
| `032672b4-77ca-42f8-a036-9711e91bd1f3@DB8EUR06FT032.eop-eur06.prod.protection.outlook.com` | message-id | Mail-flow search |
| `e161fdcf-9708-4e51-66e5-08dbb02f07be` | network-message-id | Mail-flow search |
| `4fbf4c3d80aba156c59004c12c83ff53dd64c9cf7b7a6029e98fe1da0760783a` | sha256 | Sample file (evidence integrity, not a block indicator) |

## 7. What I learned

- **Authentication results are context, not a verdict.** `none`/`none`/`permerror` is not `fail`, and this message is still phishing. Rules should key on "DMARC did not pass", not "DMARC failed".
- **The strongest signal is often the boring one.** From, Return-Path and Reply-To are three different domains and none of them is Microsoft's. Comparing those fields takes a minute and settles most triage.
- **"No link, no attachment" does not mean "no attack".** Here the reply is the payload, so detection has to cover the reply path (Reply-To mismatch, outbound mail to the attacker) and the open path (pixel domain in proxy logs).
- **Look at where hidden content lives.** The 1,008 junk tokens are invisible because they sit inside a `<style>` element. That detail gives a precise, cheap detection, not just a "word salad" observation.
- **Reread your own inferences against the evidence.** My first draft called the duplicate Content-Length headers honeypot artefacts. The same numbers in the pixel token show the sending kit wrote them. Making the analysis reproducible with a script, and testing the rules against a benign case, is what caught that.
- **Reputation is time-sensitive and partial.** 0/92 means "not flagged by these vendors at this time" (the pixel domain itself went from 9/91 to 10/92 between October and December), and an abuse score of 0% can sit on top of 41 accurate reports.
- **Verify provenance first.** A ten-second hash check proves the file analysed is the file everyone else analysed. It also matters in practice: the collection later reused the filename `sample-10.eml` for a different email.
- **One sample gives you hypotheses; a corpus tests them.** Running the same engine over 12,864 emails confirmed the main lesson (only 5.3% of phish fail DMARC), placed this email in a 189-message campaign, overturned one of my inferences (the permerror cause), and exposed two bugs in my own rules. Details are in [research/RESULTS.md](research/RESULTS.md).

## 8. Beyond one sample

See **[research/RESULTS.md](research/RESULTS.md)** for the corpus study and **[ROADMAP.md](ROADMAP.md)** for the real-world problem it points to and what to build next. In short: two-thirds of honeypot phish fail no authentication check, `dmarc=fail` has nearly vanished (26% → 0.6%, 2022 → 2026), and link-less phish need reply-path detection, which this project now provides with measured results.
