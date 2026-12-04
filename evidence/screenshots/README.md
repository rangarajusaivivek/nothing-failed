# Screenshots (captured 4 Dec 2026)

| File | Shows | How it was captured |
|---|---|---|
| `A-rendered-email.png` | The phish as a recipient sees it | Headless Chrome, JavaScript off, every non-local request aborted. The only request attempted was the tracking pixel, and it was blocked. The grey bar above the body is added by the analyst (defanged headers + capture note). |
| `B-header-analyser.png` | SPF none, DKIM none, DMARC permerror | Google Admin Toolbox Messageheader. Encoded Microsoft diagnostic headers were left out of the paste. The tool's hop table parses only one of the four Received hops. |
| `C-mailto-targets.png` | All three clickable elements and their real targets | Same offline render. Outlines, numbers and the callout are analyst annotations; targets were read from `href` attributes, defanged, and no link was opened. |
| `D-virustotal-thebandalisty.png` | Pixel domain: 10/92 | VirusTotal domain lookup (reads VirusTotal's records; does not contact the domain). |
| `D2-virustotal-access-accsecurity.png` | From domain: 0/92 | Same. |
| `D3-virustotal-thcultarfdes.png` | Envelope-sender domain: 0/92 | Same. |
