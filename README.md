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

More projects & skills: https://github.com/SSatti38
Portfolio: https://ssatti38.github.io/Salahuddin-Satti-Portfolio-IT/
