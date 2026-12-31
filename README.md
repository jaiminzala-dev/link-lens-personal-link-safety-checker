# LinkLens — Personal Link Safety Checker

A privacy-friendly, offline URL checker that explains suspicious link patterns before you open a link.

LinkLens is intended for everyday users, students, families, and small teams. Paste a URL and it highlights patterns such as misleading `@` symbols, embedded credentials, possible brand lookalikes, URL shorteners, unusual ports, and punycode hostnames.

## Features
- Interactive mode or command-line URL inspection.
- Offline analysis with Python's standard library.
- Does not open, visit, crawl, or transmit the URL.
- Plain-language explanations for warnings.
- Optional JSON report export.
- No API key or third-party dependencies.

## Requirements
Python 3.9 or newer. No extra packages.

## Run
Interactive:
```bash
python link_lens.py
```
Inspect a URL:
```bash
python link_lens.py "https://example.com/login"
```
Save a JSON report:
```bash
python link_lens.py "https://example.com" --json link_report.json
```

## Understanding results
The score is a heuristic indicator, not a probability of maliciousness. A high score means multiple configured patterns were found. A low score does not mean the link is safe.

## Limitations
- No threat-intelligence, DNS, certificate, or reputation lookups.
- Does not follow redirects or expand shortened URLs.
- Can produce false positives and false negatives.
- The brand-domain list is small and illustrative, not authoritative.
- Legitimate sites may use unusual domains, ports, or URL structures.
- Never use this tool as the only basis for deciding whether a link is safe.

## Safety advice
For unexpected messages, don't sign in or pay through the supplied link. Visit the organisation using a known address or trusted bookmark, or contact the sender through a separate verified channel.

## License
MIT
