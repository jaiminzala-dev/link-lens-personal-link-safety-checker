#!/usr/bin/env python3
"""LinkLens: offline URL risk explainer. Never visits or transmits URLs."""
import argparse, json, re, sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, unquote

SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rebrand.ly","shorturl.at"}
BRANDS={"paypal":{"paypal.com"},"google":{"google.com"},"microsoft":{"microsoft.com","live.com","office.com"},"apple":{"apple.com","icloud.com"},"amazon":{"amazon.com","amazon.in"},"facebook":{"facebook.com","fb.com"},"instagram":{"instagram.com"},"whatsapp":{"whatsapp.com","wa.me"},"netflix":{"netflix.com"},"github":{"github.com"}}
RULES=[
("embedded_credentials","high","Credentials embedded in URL","The URL contains user-info before the @ symbol.",30),
("at_symbol","high","At-sign in the address","Browsers use the hostname after @; text before it may mislead readers.",25),
("no_https","medium","Connection is not HTTPS","The link uses HTTP rather than HTTPS transport encryption.",12),
("punycode","high","Punycode hostname","Internationalized hostname encoding can be legitimate but may hide lookalike characters.",25),
("shortener","medium","URL shortener","Short links hide their final destination until expanded.",15),
("many_subdomains","medium","Many subdomains","Long subdomain chains can make the registered domain harder to notice.",10),
("long_host","low","Very long hostname","Long hostnames are harder to inspect visually.",5),
("unusual_port","medium","Non-standard web port","The URL specifies a less common web port.",10),
("brand_lookalike","high","Possible brand lookalike","A familiar brand word appears outside the common official domains listed by this tool.",25),
("uncommon_tld","low","Less common top-level domain","This TLD can occur in legitimate sites too; a TLD alone is not proof of fraud.",5),
("action_words","low","Multiple account/action keywords","Several account-related terms appear in the path or query; this is only a weak clue.",5),
]
def normalize(raw):
    s=raw.strip()
    if not s: raise ValueError("Please enter a URL.")
    if any(c.isspace() for c in s): raise ValueError("URL contains spaces; check the copied address.")
    return s if "://" in s else "https://"+s
def analyze(raw):
    url=normalize(raw)
    try: p=urlsplit(url); host=p.hostname; port=p.port
    except ValueError as e: raise ValueError(f"Could not parse URL: {e}")
    if p.scheme.lower() not in {"http","https"}: raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if not host: raise ValueError("No valid hostname was found.")
    host=host.rstrip(".").lower()
    findings=[]; score=0
    def flag(code, title, explanation, severity, points):
        nonlocal score
        findings.append({"code":code,"title":title,"explanation":explanation,"severity":severity}); score+=points
    if p.username is not None or p.password is not None:
        flag("embedded_credentials","Credentials embedded in URL","User-info appears before the @ symbol and can disguise the actual destination.","high",30)
    if "@" in p.netloc:
        flag("at_symbol","At-sign in the address","The actual hostname is after @. Text before it may be misleading.","high",25)
    if p.scheme.lower()=="http":
        flag("no_https","Connection is not HTTPS","The link uses HTTP rather than HTTPS transport encryption.","medium",12)
    if host.startswith("xn--") or ".xn--" in host:
        flag("punycode","Punycode hostname","Internationalized hostname encoding can be legitimate but may hide lookalike characters.","high",25)
    if host in SHORTENERS:
        flag("shortener","URL shortener","Short links hide their final destination until expanded.","medium",15)
    if len(host.split("."))>=5:
        flag("many_subdomains","Many subdomains","Long subdomain chains can make the registered domain harder to notice.","medium",10)
    if len(host)>55:
        flag("long_host","Very long hostname","Long hostnames are harder to inspect visually.","low",5)
    if port not in (None,80,443):
        flag("unusual_port","Non-standard web port",f"The URL specifies port {port}, which is less common for ordinary websites.","medium",10)
    for brand, domains in BRANDS.items():
        if brand in host and not any(host==d or host.endswith("."+d) for d in domains):
            flag("brand_lookalike",f"Possible {brand} lookalike","A familiar brand word appears outside the common official domains listed by this tool.","high",25); break
    tld="."+host.rsplit(".",1)[-1] if "." in host else ""
    if tld in {".zip",".mov",".top",".xyz",".click",".country",".gq",".tk"}:
        flag("uncommon_tld","Less common top-level domain",f"The hostname ends in {tld}. A TLD alone is not proof of fraud.","low",5)
    words=("login","verify","password","wallet","recover","secure","update","confirm")
    decoded=unquote((p.path or "")+"?"+(p.query or "")).lower()
    if sum(w in decoded for w in words)>=2:
        flag("action_words","Multiple account/action keywords","Several account-related terms appear in the path or query; this is only a weak clue.","low",5)
    score=min(score,100)
    level="High" if score>=50 else "Caution" if score>=20 else "Lower signal"
    try: display=host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError: display=host
    return {"input":raw,"normalized_url":url,"hostname":host,"display_hostname":display,
      "risk_score":score,"risk_level":level,
      "summary":"Patterns were found for review." if findings else "No configured warning patterns were detected. This does not prove the link is safe.",
      "findings":findings,"checked_at":datetime.now(timezone.utc).isoformat(),
      "privacy":"Checked locally. The URL was not opened or transmitted."}
def show(r):
    print("\\n"+"="*58+"\\nLINKLENS — PERSONAL LINK SAFETY CHECK\\n"+"="*58)
    print(f"Host: {r['display_hostname']}\\nRisk: {r['risk_level']} ({r['risk_score']}/100 heuristic points)\\n{r['summary']}")
    for f in r["findings"]: print(f"\\n[{f['severity'].upper()}] {f['title']}\\n  {f['explanation']}")
    print("\\n"+r["privacy"])
    print("Reminder: never enter passwords or payment details from an unexpected link.")
def main():
    ap=argparse.ArgumentParser(description="Explain suspicious URL patterns without visiting the link.")
    ap.add_argument("url",nargs="?"); ap.add_argument("--json",dest="out")
    a=ap.parse_args()
    try: raw=a.url or input("Paste a link to inspect (it will NOT be opened): "); r=analyze(raw)
    except (ValueError,EOFError,KeyboardInterrupt) as e: print(f"Input error: {e}",file=sys.stderr); return 2
    show(r)
    if a.out: Path(a.out).write_text(json.dumps(r,indent=2),encoding="utf-8"); print("JSON report saved:",a.out)
    return 0
if __name__=="__main__": raise SystemExit(main())
