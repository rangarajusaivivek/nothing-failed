#!/usr/bin/env python3
"""
triage_eml.py - static, offline triage of a single .eml file.

Reproduces every machine-checkable finding in REPORT.md from the raw sample:
hash, identity fields, Received chain, authentication results, mailto/web
links, remote images (tracking pixels), hidden text in <style> blocks, and the
claimed-event vs Date-header gap. Uses the Python standard library only.

Nothing is fetched, rendered or executed. Output indicators are defanged
unless --raw is given.

Usage:
    python3 -I tools/triage_eml.py sample/sample-10.eml
    python3 -I tools/triage_eml.py sample/sample-10.eml --json > findings.json
"""
from __future__ import annotations

import argparse
import email
import hashlib
import html
import json
import re
import sys
from email.utils import getaddresses, parsedate_to_datetime

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "aol.com", "proton.me", "protonmail.com", "gmx.com",
    "mail.com", "yandex.com", "icloud.com", "zoho.com",
}
BRANDS = ["microsoft", "office 365", "outlook", "paypal", "apple", "google",
          "amazon", "docusign", "dhl", "netflix"]


def defang(s: str) -> str:
    s = re.sub(r"^http", "hxxp", s, flags=re.I)
    s = s.replace("@", "[at]")
    return re.sub(r"\.(?=[A-Za-z0-9])", "[.]", s)


def domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].strip(" >").lower() if "@" in addr else ""


def org_domain(d: str) -> str:
    """Crude registrable-domain guess (good enough for co.uk/com; not a PSL)."""
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "ac", "gov", "net"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def first_addr(msg, header):
    """Return (display, address). Tolerates malformed headers such as
    'Microsoft account team ,_<x@y>' where a stray comma breaks RFC parsing."""
    raw = " ".join(str(v) for v in (msg.get_all(header) or []))
    m = re.search(r"^(.*?)<([^<>@\s]+@[^<>\s]+)>", raw)
    if m:
        return m.group(1).strip(' "\',_'), m.group(2)
    pairs = [p for p in getaddresses([raw]) if "@" in p[1]]
    return pairs[0] if pairs else ("", "")


MS_INFRA = (".outlook.com", ".office365.com", ".protection.outlook.com")


def parse_auth(msg):
    raw = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", raw, re.I)
        out[mech] = m.group(1).lower() if m else "absent"
    return out, " ".join(raw.split())


def received_chain(msg):
    hops = []
    for r in reversed(msg.get_all("Received") or []):  # origin first
        r = " ".join(str(r).split())
        frm = re.search(r"from\s+(\S+)(?:\s+\(([^)]*)\))?", r)
        by = re.search(r"\bby\s+(\S+)", r)
        when = r.rsplit(";", 1)[-1].strip() if ";" in r else ""
        hops.append({"from": frm.group(1) if frm else "", "from_ip": (frm.group(2) or "") if frm else "",
                     "by": by.group(1) if by else "", "time": when})
    return hops


def body_html(msg) -> str:
    parts = msg.walk() if msg.is_multipart() else [msg]
    for p in parts:
        if p.get_content_type() == "text/html":
            payload = p.get_payload(decode=True) or b""
            return payload.decode(p.get_content_charset() or "utf-8", "replace")
    return ""


def attachments(msg):
    out = []
    for p in msg.walk():
        fn = p.get_filename()
        if fn or (p.get_content_disposition() == "attachment"):
            data = p.get_payload(decode=True) or b""
            out.append({"filename": fn, "type": p.get_content_type(),
                        "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return out


def analyse(path: str) -> dict:
    raw = open(path, "rb").read()
    msg = email.message_from_bytes(raw)
    f = {"file": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    from_name, from_addr = first_addr(msg, "From")
    _, reply_to = first_addr(msg, "Reply-To")
    _, return_path = first_addr(msg, "Return-Path")
    f["identity"] = {
        "from_display": from_name, "from": from_addr, "reply_to": reply_to,
        "return_path": return_path, "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")), "message_id": str(msg.get("Message-ID", "")),
        "sender_ip": str(msg.get("X-Sender-IP", "")),
        "from_header_raw": " ".join(str(msg.get("From", "")).split()),
    }
    f["auth"], f["auth_raw"] = parse_auth(msg)
    f["received_chain"] = received_chain(msg)
    f["content_length_headers"] = msg.get_all("Content-Length") or []
    f["ms_filtering"] = {k: str(msg.get(k, "")) for k in (
        "X-MS-Exchange-Organization-SCL", "X-MS-Exchange-Organization-PCL",
        "X-Microsoft-Antispam", "X-MS-Exchange-Organization-AuthAs", "X-SID-Result")}
    deliv = str(msg.get("X-Microsoft-Antispam-Mailbox-Delivery", ""))
    f["ms_filtering"]["mailbox_delivery"] = ";".join(
        x for x in deliv.split(";") if x.split(":")[0] in {"wl", "pcwl", "dest", "OFR"})

    body = body_html(msg)
    f["body_chars"] = len(body)
    links = [html.unescape(h) for h in re.findall(r'href\s*=\s*["\']([^"\']+)', body, re.I)]
    f["links"] = links
    f["web_links"] = [l for l in links if re.match(r"https?://", l, re.I)]
    f["mailto_links"] = [l for l in links if l.lower().startswith("mailto:")]
    imgs = re.findall(r"<img\b[^>]*>", body, re.I)
    f["remote_images"] = []
    for tag in imgs:
        src = re.search(r'src\s*=\s*["\']([^"\']+)', tag, re.I)
        tiny = bool(re.search(r'(width|height)\s*=\s*["\']?(0|1)(px)?["\']?', tag, re.I))
        hidden = "visibility:hidden" in tag.replace(" ", "").lower() or "display:none" in tag.replace(" ", "").lower()
        if src:
            f["remote_images"].append({"src": src.group(1), "tracking_pixel": tiny or hidden})
    # text inside <style> blocks that is not CSS (hash-busting / Bayesian poisoning)
    junk = []
    for s in re.findall(r"<style[^>]*>(.*?)</style>", body, re.I | re.S):
        if "{" not in s:
            junk.extend(s.split())
    f["style_block_junk_tokens"] = len(junk)
    f["style_block_sample"] = " ".join(junk[:15])
    text = " ".join(html.unescape(re.sub(r"<style.*?</style>|<[^>]+>", " ", body, flags=re.S | re.I)).split())
    f["rendered_text"] = text[:900]
    f["attachments"] = attachments(msg)

    # claimed event vs message Date
    gap = None
    m = re.search(r"Date:\s*([A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d [+-]\d{4})", text)
    try:
        if m:
            gap = (parsedate_to_datetime(f["identity"]["date"]) - parsedate_to_datetime(m.group(1))).total_seconds()
    except (TypeError, ValueError):
        pass
    f["claimed_event_to_date_header_seconds"] = gap
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    f["ips_in_body"] = sorted(set(ips))

    # ---- signals -------------------------------------------------------
    sig = []
    fd, rd, rp = domain_of(from_addr), domain_of(reply_to), domain_of(return_path)
    brand = next((b for b in BRANDS if b in (from_name + " " + f["identity"]["subject"]).lower()), None)
    idt_raw = f["identity"]["from_header_raw"]
    if re.search(r'^[^"<]*,\s*_?\s*<[^>]*@', idt_raw):
        sig.append("Ambiguous From: unquoted comma before the address (parsers disagree on the sender)"
                   + ("; ' ,_<' sending-kit marker" if " ,_<" in idt_raw else ""))
    if re.search(r'@[^>]*>\s*,\s*[^,]*<[^>]*@', idt_raw):
        sig.append("Ambiguous From: two angle-bracket addresses in one From header")
    if re.search(r'@[^>\s]+\.>', idt_raw):
        sig.append("Ambiguous From: trailing-dot domain in the address")
    if fd.endswith(".onmicrosoft.com"):
        sig.append(f"Sent from a default Microsoft 365 tenant domain ({fd}) - authenticates normally; judge on content")
    if brand and brand.split()[0] not in fd:
        sig.append(f"Display name/subject claims '{brand}' but From domain is {fd}")
    if rd and org_domain(rd) != org_domain(fd):
        sig.append(f"Reply-To domain {rd} differs from From domain {fd}" + (" (free webmail)" if rd in FREE_MAIL else ""))
    if rp and org_domain(rp) != org_domain(fd):
        sig.append(f"Envelope sender domain {rp} differs from From domain {fd}")
    unauth = {k: v for k, v in f["auth"].items() if v != "pass"}
    if unauth:
        explicit_fail = any(v in ("fail", "softfail") for v in f["auth"].values())
        sig.append("No passing authentication: " + ", ".join(f"{k}={v}" for k, v in f["auth"].items())
                   + ("" if explicit_fail else "  (note: nothing 'failed' - a fail-only rule would not fire)"))
    if f["mailto_links"] and not f["web_links"]:
        tgt = sorted({domain_of(l[7:].split("?")[0]) for l in f["mailto_links"]})
        sig.append(f"All {len(f['mailto_links'])} links are mailto: (to {', '.join(tgt)}); no web links - payload is the reply")
    for im in f["remote_images"]:
        if im["tracking_pixel"]:
            sig.append(f"Hidden 1x1 remote image (open tracking) on {im['src'].split('/')[2]}"
                       + (" over plain HTTP" if im["src"].lower().startswith("http:") else ""))
    if f["style_block_junk_tokens"] > 50:
        sig.append(f"{f['style_block_junk_tokens']} non-CSS tokens hidden in a <style> block (hash-busting / Bayesian poisoning)")
    if "sign.in" in text:
        sig.append("Heading typo 'sign.in'")
    if gap is not None and 0 <= gap < 60:
        sig.append(f"Claimed sign-in is only {gap:.0f}s before the Date header")
    cl = f["content_length_headers"]
    for im in f["remote_images"]:
        hits = [c for c in cl if c and c in im["src"]]
        if hits:
            sig.append(f"Content-Length values {', '.join(hits)} reappear in the pixel token (generated by the sending kit)")
    if not f["attachments"]:
        sig.append("No attachments")
    f["signals"] = sig
    return f


def print_report(f: dict, raw: bool):
    d = (lambda s: s) if raw else defang
    idt = f["identity"]
    print(f"== {f['file']}  ({f['bytes']} bytes)\nSHA-256  {f['sha256']}\n")
    print("-- Identity")
    print(f"  From         : \"{idt['from_display']}\" <{d(idt['from'])}>")
    print(f"  Reply-To     : {d(idt['reply_to']) or '-'}")
    print(f"  Return-Path  : {d(idt['return_path']) or '-'}")
    print(f"  X-Sender-IP  : {d(idt['sender_ip']) or '-'}")
    print(f"  Subject      : {idt['subject']}\n  Date         : {idt['date']}")
    print("\n-- Authentication-Results\n  " + "  ".join(f"{k}={v}" for k, v in f["auth"].items()))
    print("\n-- Received chain (origin first)")
    for i, h in enumerate(f["received_chain"], 1):
        ext = not h["from"].lower().endswith(MS_INFRA)
        host = d(h["from"]) if ext else h["from"]
        ip = d(h["from_ip"]) if ext else h["from_ip"]
        print(f"  {i}. {host} [{ip}] -> {h['by']}  @ {h['time']}{'   <-- external hop' if ext else ''}")
    raw_from = f["identity"].get("from_header_raw", "")
    if raw_from:
        print(f"\n-- Raw From header: {d(raw_from) if not raw else raw_from}")
    print("\n-- Microsoft filtering\n  " + "\n  ".join(f"{k}: {v}" for k, v in f["ms_filtering"].items()))
    print("\n-- Links")
    for l in f["links"]:
        print("  " + d(l))
    print("\n-- Remote images")
    for im in f["remote_images"]:
        print(f"  {'[PIXEL] ' if im['tracking_pixel'] else ''}{d(im['src'])}")
    print(f"\n-- Hidden <style> junk: {f['style_block_junk_tokens']} tokens  e.g. \"{f['style_block_sample']}\"")
    print(f"-- IPs claimed in body: {', '.join(d(i) for i in f['ips_in_body']) or '-'}")
    print(f"-- Attachments: {len(f['attachments'])}")
    print("\n== SIGNALS")
    for s in f["signals"]:
        if not raw and s.startswith("Heading typo"):
            print("  [!] " + s)
            continue
        print("  [!] " + (s if raw else re.sub(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b", lambda m: defang(m.group(0)), s)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("eml")
    ap.add_argument("--json", action="store_true", help="emit JSON (raw, not defanged)")
    ap.add_argument("--raw", action="store_true", help="do not defang text output")
    a = ap.parse_args()
    f = analyse(a.eml)
    if a.json:
        json.dump(f, sys.stdout, indent=2)
        print()
    else:
        print_report(f, a.raw)


if __name__ == "__main__":
    main()
