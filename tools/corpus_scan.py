#!/usr/bin/env python3
"""
corpus_scan.py - run the triage engine over a directory of .eml files and
write one feature row per message (CSV), for corpus-level measurement.

Offline only: nothing is fetched, rendered or executed.

Usage:
    python3 -I tools/corpus_scan.py <eml_dir> <out.csv> [--label phish|benign] [--workers N]
"""
from __future__ import annotations

import argparse
import csv
import email
import hashlib
import html
import os
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from triage_eml import BRANDS, FREE_MAIL, domain_of, first_addr, org_domain, parse_auth  # noqa: E402

URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.I)
PHONE_RE = re.compile(r"(?:\+?1[\s.-]?)?\(?\b[2-9]\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b")
CALL_RE = re.compile(r"\b(call|contact (?:us|our)|helpline|toll[- ]free|support line)\b", re.I)
MAX_PART = 3_000_000  # skip decoding huge parts for speed


def parts(msg):
    return msg.walk() if msg.is_multipart() else [msg]


def decoded(p):
    try:
        raw = p.get_payload(decode=True) or b""
    except Exception:
        return ""
    if len(raw) > MAX_PART:
        raw = raw[:MAX_PART]
    try:
        return raw.decode(p.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def features(path: str) -> dict:
    raw = open(path, "rb").read()
    msg = email.message_from_bytes(raw)
    r = {"file": os.path.basename(path), "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    from_name, from_addr = first_addr(msg, "From")
    _, reply_to = first_addr(msg, "Reply-To")
    _, ret = first_addr(msg, "Return-Path")
    fd, rd, rp = domain_of(from_addr), domain_of(reply_to), domain_of(ret)
    r.update(from_display=from_name[:80], from_domain=fd, reply_domain=rd, return_domain=rp,
             subject=" ".join(str(msg.get("Subject", "")).split())[:120])
    try:
        r["year"] = parsedate_to_datetime(str(msg.get("Date"))).year
    except Exception:
        r["year"] = ""
    auth, auth_raw = parse_auth(msg)
    r.update(spf=auth["spf"], dkim=auth["dkim"], dmarc=auth["dmarc"], auth_raw=auth_raw[:300])

    htmls, texts, att_types = [], [], []
    for p in parts(msg):
        if p.is_multipart():
            continue
        ctype = p.get_content_type()
        if p.get_filename() or p.get_content_disposition() == "attachment":
            att_types.append(ctype)
            continue
        if ctype == "text/html":
            htmls.append(decoded(p))
        elif ctype == "text/plain":
            texts.append(decoded(p))
    body = "\n".join(htmls)
    plain = "\n".join(texts)
    hrefs = [html.unescape(h) for h in re.findall(r'href\s*=\s*["\']?([^"\'\s>]+)', body, re.I)]
    web = [h for h in hrefs if re.match(r"https?://", h, re.I)] + URL_RE.findall(plain)
    mailto = [h for h in hrefs if h.lower().startswith("mailto:")]
    tel = [h for h in hrefs if h.lower().startswith("tel:")]
    r.update(n_web_links=len(web), n_mailto=len(mailto), n_tel=len(tel),
             n_attach=len(att_types), attach_types="|".join(sorted(set(att_types)))[:120])

    pix, pix_hosts = 0, []
    for tag in re.findall(r"<img\b[^>]*>", body, re.I):
        t = tag.replace(" ", "").lower()
        if re.search(r'(width|height)=["\']?(0|1)(px)?["\'\s>]', t) or "visibility:hidden" in t or "display:none" in t:
            m = re.search(r'src=["\']?(https?://[^"\'\s>]+)', tag, re.I)
            if m:
                pix += 1
                pix_hosts.append(m.group(1).split("/")[2].lower())
    r.update(n_pixels=pix, pixel_hosts="|".join(sorted(set(pix_hosts))))
    junk = 0
    for s in re.findall(r"<style[^>]*>(.*?)</style>", body, re.I | re.S):
        if "{" not in s:
            junk += len(s.split())
    r["style_junk_tokens"] = junk
    cl = msg.get_all("Content-Length") or []
    r["n_content_length_hdrs"] = len(cl)
    r["cl_in_pixel"] = int(any(c.strip() and any(c.strip() in h for h in re.findall(r"<img[^>]+>", body)) for c in cl))
    r["from_malformed"] = int(bool(re.search(r",\s*_?\s*<", str(msg.get("From", "")))))

    text = html.unescape(re.sub(r"<style.*?</style>|<script.*?</script>|<[^>]+>", " ", body, flags=re.S | re.I)) + " " + plain
    text = " ".join(text.split())
    r["phone_cta"] = int(bool(PHONE_RE.search(text)) and bool(CALL_RE.search(text)))
    r["sign_in_typo"] = int("sign.in" in text.lower())
    brand = next((b for b in BRANDS if b in (from_name + " " + r["subject"]).lower()), "")
    r["brand"] = brand
    r["brand_offdomain"] = int(bool(brand) and brand.split()[0] not in fd)
    r["reply_diverted"] = int(bool(rd) and org_domain(rd) != org_domain(fd))
    r["reply_webmail"] = int(rd in FREE_MAIL)
    r["linkless"] = int(len(web) == 0 and len(att_types) == 0)
    return r


def safe(path):
    try:
        return features(path)
    except Exception as e:  # keep the scan going; record the failure
        return {"file": os.path.basename(path), "error": f"{type(e).__name__}: {e}"[:200]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("eml_dir")
    ap.add_argument("out_csv")
    ap.add_argument("--label", default="phish")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    a = ap.parse_args()
    files = sorted(os.path.join(a.eml_dir, f) for f in os.listdir(a.eml_dir) if f.endswith(".eml"))
    with ProcessPoolExecutor(a.workers) as ex:
        rows = list(ex.map(safe, files, chunksize=64))
    keys = []
    for row in rows:
        row["label"] = a.label
        for k in row:
            if k not in keys:
                keys.append(k)
    with open(a.out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} rows, {sum('error' in r and r.get('error') for r in rows)} errors -> {a.out_csv}")


if __name__ == "__main__":
    main()
