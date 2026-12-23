#!/usr/bin/env python3
"""Extract indicators of compromise (IOCs) from text, logs, or email content.

Usage:
    python3 ioc_extractor.py report.txt
    cat auth.log | python3 ioc_extractor.py --format json
    python3 ioc_extractor.py report.txt --defang --format csv -o iocs.csv
"""
import argparse, csv, ipaddress, json, re, sys
from collections import OrderedDict

PATTERNS = OrderedDict([
    ("url", re.compile(r"\b(?:hxxps?|https?)://(?:\[\.\]|[@]|[^\s<>\"')\]])+", re.I)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+(?:@|\[@\]|\[at\])[A-Za-z0-9.-]+(?:\.|\[\.\])[A-Za-z]{2,}\b", re.I)),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b")),
    ("domain", re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|co|info|biz|xyz|top|site|online|ru|cn|uk|de|ae|pk)\b", re.I)),
])

def refang(value):
    v = value.strip().rstrip(".,;:")
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v.replace("[.]", ".").replace("[@]", "@").replace("[at]", "@")

def defang(value):
    v = re.sub(r"^http", "hxxp", value, flags=re.I)
    return v.replace(".", "[.]").replace("@", "[@]")

def extract(text):
    found = {k: [] for k in PATTERNS}
    seen = {k: set() for k in PATTERNS}
    url_domains = set()
    for kind, pattern in PATTERNS.items():
        for raw in pattern.findall(text):
            value = refang(raw)
            if kind == "ipv4":
                try:
                    value = str(ipaddress.IPv4Address(value))
                except ValueError:
                    continue
            if kind in ("md5", "sha1", "sha256"):
                value = value.lower()
            if kind == "domain":
                value = value.lower()
                if value in url_domains:
                    continue
            if value not in seen[kind]:
                seen[kind].add(value)
                found[kind].append(value)
                if kind == "url":
                    m = re.search(r"://([^/:]+)", value)
                    if m:
                        url_domains.add(m.group(1).lower())
    # A domain that only appears inside a captured URL/email is not repeated.
    email_domains = {e.split("@")[-1].lower() for e in found["email"]}
    found["domain"] = [d for d in found["domain"] if d not in email_domains]
    return {k: v for k, v in found.items() if v}

def main():
    p = argparse.ArgumentParser(description="Extract IOCs from a file or stdin.")
    p.add_argument("file", nargs="?", help="Input file (default: stdin)")
    p.add_argument("--format", choices=("text", "json", "csv"), default="text")
    p.add_argument("--defang", action="store_true", help="Defang URLs, IPs, domains and emails for safe sharing")
    p.add_argument("-o", "--output", help="Write to this file instead of stdout")
    args = p.parse_args()
    text = open(args.file, encoding="utf-8", errors="ignore").read() if args.file else sys.stdin.read()
    result = extract(text)
    if args.defang:
        result = {k: [defang(v) if k in ("url", "email", "ipv4", "domain") else v for v in vals]
                  for k, vals in result.items()}
    out = open(args.output, "w", encoding="utf-8", newline="") if args.output else sys.stdout
    try:
        if args.format == "json":
            json.dump(result, out, indent=2); out.write("\n")
        elif args.format == "csv":
            w = csv.writer(out); w.writerow(["type", "indicator"])
            for kind, vals in result.items():
                for v in vals: w.writerow([kind, v])
        else:
            if not result:
                out.write("No IOCs found.\n")
            for kind, vals in result.items():
                out.write(f"{kind.upper()} ({len(vals)})\n")
                for v in vals: out.write(f"  {v}\n")
    finally:
        if args.output: out.close()

if __name__ == "__main__":
    main()
