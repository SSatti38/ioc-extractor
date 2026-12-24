# IOC Extractor

Extract indicators of compromise from reports, logs, and email text — then export them safely for a SOC ticket.

## What it extracts
URLs, email addresses, IPv4 addresses, domains, and MD5 / SHA1 / SHA256 hashes. Defanged indicators such as `hxxps://evil[.]example[.]com` are recognised, duplicates are removed, and invalid IP addresses are ignored.

## How to use
```bash
python3 ioc_extractor.py report.txt
python3 ioc_extractor.py report.txt --defang
python3 ioc_extractor.py report.txt --format json
python3 ioc_extractor.py report.txt --format csv -o iocs.csv
cat auth.log | python3 ioc_extractor.py
```

No dependencies beyond Python 3.

## Analyst workflow

Extracting indicators is step one. This is how I use the output in a SOC ticket:

1. **Extract and defang** — pull URLs, domains, IPs, emails, and hashes from the report or alert; export defanged so the ticket itself is safe to share.
2. **Clean** — remove duplicates and obvious false positives: your own domains, major provider infrastructure (Microsoft/Google mail and update servers), and version numbers that only look like IP addresses.
3. **Enrich** — check each remaining indicator against reputation/threat-intel sources and note first-seen dates. A brand-new domain claiming to be a bank is a strong signal.
4. **Hunt** — search the last 7–30 days across email gateway, proxy/DNS, and endpoint logs for every indicator. Record "searched, not found" as well as hits — a negative result is evidence too.
5. **Decide** — block, monitor, or dismiss, per indicator, with the reason in the ticket. Blocking a shared CDN IP on one report can break legitimate services; context decides.
6. **Close the loop** — attach the defanged IOC list, hunt results, and verdict to the ticket so the next analyst can re-run the same search.

### MITRE ATT&CK context

Indicators usually point at these stages, which is how I prioritise the hunt:

| Stage | Example techniques | Hunt priority |
|---|---|---|
| Initial Access | Phishing T1566 | Search mail logs first — who else received it? |
| Command and Control | Application Layer Protocol T1071, Web Protocols T1071.001 | Search proxy/DNS for outbound connections |
| Exfiltration | Exfiltration Over Web Service T1567 | Check volume and destination if a hit is found |

Sample write-up: [investigations/02-ioc-hunt-from-report.md](investigations/02-ioc-hunt-from-report.md) (synthetic lab data).

More projects & skills: https://github.com/SSatti38
Portfolio: https://ssatti38.github.io/Salahuddin-Satti-Portfolio-IT/
