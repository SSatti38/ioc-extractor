# Investigation 02 — IOC hunt from a threat report (synthetic lab data)

> All indicators below are invented/defanged for training. No real employer or user data.

## Alert
A threat-intel report describes a phishing campaign using a fake invoice lure. Task: extract the indicators and check whether any of them touched our environment.

## Evidence — extracted with IOC Extractor
From the report text (including defanged entries), after dedupe:
- Domains: `invoice-docs-share[.]example`, `cdn-files-host[.]example`
- URL: `hxxps://invoice-docs-share[.]example/inv/8841`
- IP: `203.0.113[.]45` (TEST-NET-3 documentation range — synthetic)
- SHA256: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (well-known empty-file hash, used here as a placeholder)
- Removed as false positives: the report publisher's own domain, a Microsoft update domain, and a software version string that resembled an IP.

## Analysis — hunt results (synthetic)
| Indicator | Email gateway | Proxy/DNS (30 days) | Endpoint |
|---|---|---|---|
| invoice-docs-share[.]example | 3 messages delivered | No clicks | — |
| cdn-files-host[.]example | Not seen | Not seen | — |
| 203.0.113[.]45 | Not seen | Not seen | — |
| SHA256 placeholder | Not seen | — | Not seen |

Three delivered messages, zero clicks, zero endpoint hits. Exposure is limited to delivery.

## MITRE ATT&CK
- Phishing — T1566 (delivery)
- Command and Control, Web Protocols — T1071.001 (what the second domain/IP would have been used for; not observed)

## Verdict
**Campaign reached us, no compromise observed.** Confidence medium-high: hunt covered mail, proxy/DNS, and endpoint for 30 days.

## Actions
1. Block both domains and the IP at gateway and proxy.
2. Purge the 3 delivered messages; notify those recipients.
3. Keep indicators on watchlist for 90 days; re-hunt if new variants appear.
4. Ticket records the negative results explicitly, with search ranges, so the hunt is reproducible.

## What I would do next
- Check for lookalike sender domains in the same period.
- Confirm no mailbox rules were created by the 3 recipients after delivery (a common post-phish persistence step).
