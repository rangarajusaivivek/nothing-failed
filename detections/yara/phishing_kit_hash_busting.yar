/*
   Phishing-kit fingerprints first seen in Phishing Pot sample-10.eml
   (Microsoft "unusual sign-in" reply-harvesting lure, Sep 2023) and measured
   across 12,864 Phishing Pot messages and 4,150 SpamAssassin ham messages.
   See research/RESULTS.md for hit counts. Scan raw .eml files or MTA spool.
   Limitation: YARA sees the raw message, so bodies sent as base64 or
   quoted-printable are not decoded and will be missed by the body rules.

   Author: Sai Vivek Rangaraju   Date: 2026-12-03   License: MIT (see LICENSE)
*/

rule EML_StyleBlock_HashBusting_Junk
{
    meta:
        description = "HTML email with a <style> element that holds no CSS rules - only filler words (Bayesian poisoning / hash-busting text that never renders)"
        author = "Sai Vivek Rangaraju"
        date = "2026-12-03"
        reference = "https://github.com/rf-peixoto/phishing_pot"
        mitre = "T1566"
    strings:
        // <style ...> followed by 400+ characters with no '{', ';', ':' or tag.
        // Real CSS has a rule brace, or ';' / ':' in @import and @font-face lines,
        // long before 400 characters. v2.2 added ';' and ':' after a legitimate
        // template (a long @import font list) fired v2.1 in the analyst's inbox.
        // Kept short on purpose: YARA caps regex match length.
        $junk_style = /<style[^>]{0,40}>[^{<;:]{400}/ nocase
        $hdr = /\n(Received|From|Subject):/
    condition:
        $hdr and $junk_style
}

rule EML_Kit_ContentLength_Header_With_Track_Pixel
{
    meta:
        description = "Top-level Content-Length header (not an RFC 5322 message header) together with a /track/<token> remote image. In the source kit the Content-Length values are echoed inside the pixel token; YARA cannot back-reference, so this rule checks co-occurrence only (tools/triage_eml.py checks the echo)"
        author = "Sai Vivek Rangaraju"
        date = "2026-12-03"
        reference = "https://github.com/rf-peixoto/phishing_pot"
    strings:
        $cl = /\nContent-Length: [0-9]{5,9}\r?\n/
        $img = /<img[^>]{0,200}src=["']?https?:\/\/[^"'>]{0,120}\/track\/[A-Za-z0-9]{20,80}/ nocase
    condition:
        $cl and $img
}

rule EML_Kit_From_Comma_Underscore
{
    meta:
        description = "From header with the ' ,_<address>' construction used by one sending kit (522 Phishing Pot messages, 2023-2024; Microsoft, Facebook, warranty and retail lures)"
        author = "Sai Vivek Rangaraju"
        date = "2026-12-03"
    strings:
        $from = /\nFrom: [^\r\n<]{1,80} ,_<[^>\r\n]{3,120}@[^>\r\n]{3,120}>/
    condition:
        $from
}

rule EML_MailtoOnly_Brand_Alert
{
    meta:
        description = "Security-alert style email whose call-to-action buttons are mailto: links (reply harvesting) and which carries no http(s) hyperlink"
        author = "Sai Vivek Rangaraju"
        date = "2026-12-03"
    strings:
        $mailto = /href=["']mailto:[^"']{5,200}(subject|body)=/ nocase
        $http_href = /href=["']https?:/ nocase
        $alert1 = "unusual sign" nocase
        $alert2 = "sign-in activity" nocase
        $alert3 = "report the user" nocase
        $alert4 = "verify your account" nocase
        $alert5 = "security alert" nocase
    condition:
        #mailto >= 2 and not $http_href and any of ($alert*)
}
