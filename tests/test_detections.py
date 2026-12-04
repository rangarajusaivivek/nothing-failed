#!/usr/bin/env python3
"""
Offline tests for detections/sigma/*.yml and detections/yara/*.yar.

Each case is a header set (or the real sample) with the rules that MUST and
MUST NOT fire. Two cases are regression tests for bugs found during corpus
evaluation:
  * template v1 missed siblings whose Reply-To is a lookalike domain, not webmail
  * the tenant rule fired on every *.onmicrosoft.com message, because
    'contains Microsoft' also matched the address itself

Run:  python3 -I tests/test_detections.py        (needs PyYAML; yara-python optional)
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import sigma_eval as se  # noqa: E402

RULES = {p.stem: se.load(p) for p in sorted((ROOT / "detections" / "sigma").glob("*.yml"))}
SAMPLE = se.event_from_bytes((ROOT / "sample" / "sample-10.eml").read_bytes())

T = "ms_unusual_signin_reply_diversion"
B = "brand_display_name_webmail_reply_to"
W = "reply_to_webmail_without_dmarc_pass"
A = "from_header_ambiguity"
O = "onmicrosoft_tenant_brand_display"

CASES = [
    ("real sample-10.eml", SAMPLE, {T, B, W, A}, {O}),
    ("genuine Microsoft alert (authenticates, no Reply-To)", {
        "From": "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>",
        "Subject": "Microsoft account unusual sign-in activity",
        "Authentication-Results": "spf=pass smtp.mailfrom=accountprotection.microsoft.com; dkim=pass "
                                  "header.d=accountprotection.microsoft.com; dmarc=pass action=none "
                                  "header.from=accountprotection.microsoft.com"}, set(), {T, B, W, A, O}),
    ("REGRESSION sibling with lookalike-domain Reply-To (v1 missed 36 of these)", {
        "From": "Microsoft account team ,_<no-reply@dinatieerty.com>",
        "Subject": "Microsoft account unusual signin activity",
        "Reply-To": "report@secaccinfoacesseesp.com",
        "Authentication-Results": "spf=none smtp.mailfrom=dinatieerty.com; dkim=none; dmarc=none action=none "
                                  "header.from=dinatieerty.com"}, {T, A}, {W, B, O}),
    ("advance-fee reply lure, no brand", {
        "From": "Barrister James Cole <office@lawchambers-intl.com>",
        "Subject": "PLEASE TREAT THIS AS MATTER OF URGENCY",
        "Reply-To": "jamescole.chambers@gmail.com",
        "Authentication-Results": "spf=pass smtp.mailfrom=lawchambers-intl.com; dkim=none; dmarc=none"},
     {W}, {T, B, A, O}),
    ("personal webmail sender replying to the same webmail (benign)", {
        "From": "Alex <alex.smith@gmail.com>", "Subject": "lunch?", "Reply-To": "alex.smith@gmail.com",
        "Authentication-Results": "spf=pass; dkim=pass; dmarc=pass header.from=gmail.com"}, set(), {T, B, W, A, O}),
    ("mailing list with Reply-To to the list (benign)", {
        "From": "Jane Doe <jane@example.org>", "Subject": "Re: [dev] release notes",
        "Reply-To": "dev@lists.example.org",
        "Authentication-Results": "spf=pass; dkim=pass; dmarc=pass header.from=example.org"}, set(), {T, B, W, A, O}),
    ("trailing-dot / multi-address From", {
        "From": "Kundendienst, <service@stayfriends.de.>, Kundendienst, <service@stayfriends.de>",
        "Subject": "Ihr Gutschein", "Authentication-Results": "spf=pass; dkim=none; dmarc=none"}, {A}, {T, B, W, O}),
    ("tenant domain with brand display name", {
        "From": "PayPal Reward Center <noreply@contoso8812.onmicrosoft.com>",
        "Subject": "Your reward", "Authentication-Results": "spf=pass; dkim=pass; dmarc=none"}, {O}, {T, A}),
    ("REGRESSION tenant domain, no brand ('Microsoft' only inside the address)", {
        "From": "Casino Rewards <promo@luckyspin77.onmicrosoft.com>",
        "Subject": "Free spins", "Authentication-Results": "spf=pass; dkim=pass; dmarc=none"}, set(), {O, T, B}),
]


def main():
    fails = checks = 0
    for name, ev, must, must_not in CASES:
        for rule in sorted(must | must_not):
            got = se.matches(RULES[rule], ev)
            ok = got == (rule in must)
            checks += 1
            fails += not ok
            if not ok:
                print(f"[FAIL] {rule:38s} on {name}: matched={got}")
        print(f"[{'ok' if all(se.matches(RULES[r], ev) == (r in must) for r in must | must_not) else '!!'}] {name}")
    try:
        import yara
        r = yara.compile(filepath=str(ROOT / "detections" / "yara" / "phishing_kit_hash_busting.yar"))
        hits = {m.rule for m in r.match(str(ROOT / "sample" / "sample-10.eml"))}
        checks += 1
        if len(hits) == 4:
            print(f"[ok] YARA: all 4 rules fire on sample-10.eml")
        else:
            fails += 1
            print(f"[FAIL] YARA hits on sample-10.eml: {sorted(hits)}")
    except ImportError:
        print("[skip] yara-python not installed")
    print(f"\n{checks - fails}/{checks} checks passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
