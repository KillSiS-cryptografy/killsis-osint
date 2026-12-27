#!/usr/bin/env python3
import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULTS = {
    "timeout": 8,
    "workers": 24,
    "user_agent": "Mozilla/5.0 (compatible; killsis-osint/1.0)",
    "doh_url": "https://dns.google/resolve",
    "crtsh_url": "https://crt.sh/?q=%25.{domain}&output=json",
    "ip_geo_url": "http://ip-api.com/json/{ip}",
    "gravatar_url": "https://www.gravatar.com/avatar/{hash}?d=404",
    "whois_server": "whois.iana.org",
    "whois_port": 43,
    "cases_dir": "cases",
    "max_body": 400000,
    "port_scan_delay": 0.05,
    "ai": {
        "provider": "ollama",
        "ollama_url": "http://localhost:11434",
        "openai_url": "https://api.openai.com/v1",
        "model": "killsis-osint",
        "language": "ro",
        "api_key_env": "OPENAI_API_KEY",
        "temperature": 0.3
    },
    "sites": [],
    "subdomain_words": ["www", "mail", "api", "dev", "staging", "admin", "vpn", "ftp", "blog", "shop", "app", "test", "beta", "cdn", "ns1", "ns2", "mx", "smtp", "pop", "imap", "webmail", "portal", "remote", "git", "jenkins", "grafana", "kibana", "elastic", "db", "mysql", "postgres", "redis", "mongo", "backup", "old", "new", "m", "mobile", "static", "assets", "img", "images", "video", "docs", "support", "help", "status", "monitor", "auth", "login", "sso", "oauth", "internal", "intranet", "corp", "office", "cloud", "aws", "azure", "gcp", "k8s", "docker", "ci", "cd", "build", "deploy", "stage", "prod", "demo", "sandbox", "lab", "vpn2", "gateway", "proxy", "firewall", "router", "switch", "server", "host", "node", "cluster", "master", "slave", "primary", "secondary"],
    "common_ports": [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017],
    "dork_templates": {
        "domain": ["site:{target}", "site:{target} filetype:pdf", "site:{target} inurl:admin", "site:{target} inurl:login", "site:{target} ext:env OR ext:sql OR ext:bak", "\"@{target}\"", "site:pastebin.com \"{target}\"", "site:github.com \"{target}\""],
        "person": ["\"{target}\"", "\"{target}\" email", "\"{target}\" site:linkedin.com", "\"{target}\" site:facebook.com", "\"{target}\" site:instagram.com", "\"{target}\" filetype:pdf"],
        "company": ["\"{target}\" employees", "\"{target}\" site:linkedin.com/company", "\"{target}\" breach OR leak", "\"{target}\" filetype:xlsx OR filetype:csv"]
    },
    "phone_prefixes": {"40": "Romania", "373": "Moldova", "44": "United Kingdom", "49": "Germany", "33": "France", "39": "Italy", "34": "Spain", "1": "USA/Canada", "380": "Ukraine", "48": "Poland", "36": "Hungary", "359": "Bulgaria", "381": "Serbia"},
    "tech_markers": {"WordPress": ["wp-content", "wp-includes"], "Drupal": ["drupal", "/sites/default/"], "Joomla": ["joomla", "/media/system/"], "Shopify": ["cdn.shopify.com"], "Wix": ["wix.com", "wixstatic"], "Squarespace": ["squarespace"], "React": ["react", "__next"], "Next.js": ["__next", "_next/static"], "Vue": ["vue", "__vue"], "Angular": ["ng-version", "angular"], "Laravel": ["laravel_session"], "Django": ["csrftoken", "django"], "nginx": ["nginx"], "Apache": ["apache"], "Cloudflare": ["cloudflare", "cf-ray"]}
}

def deep_merge(base, extra):
    out = dict(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out

def load_config(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [path] if path else [os.path.join(os.getcwd(), "config.json"), os.path.join(here, "config.json"), os.path.join(here, "config.example.json")]
    for cand in candidates:
        if cand and os.path.exists(cand):
            with open(cand, encoding="utf-8") as f:
                cfg = deep_merge(cfg, json.load(f))
            break
    return cfg

def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()

def fetch(cfg, url, method="GET", data=None, headers=None, follow=True):
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", cfg["user_agent"])
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    opener = urllib.request.build_opener()
    if not follow:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=cfg["timeout"]) as resp:
            body = resp.read(cfg["max_body"])
            return {"status": resp.status, "url": resp.geturl(), "headers": dict(resp.headers.items()), "body": body}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(cfg["max_body"])
        except Exception:
            body = b""
        return {"status": e.code, "url": e.geturl() if hasattr(e, "geturl") else url, "headers": dict(e.headers.items()) if e.headers else {}, "body": body}
    except Exception as e:
        return {"status": 0, "url": url, "headers": {}, "body": b"", "error": str(e)}

def body_text(resp):
    raw = resp.get("body") or b""
    if isinstance(raw, str):
        return raw
    return raw.decode("utf-8", "ignore")

def evaluate_username(site, status, text):
    low = (text or "").lower()
    not_marker = (site.get("not_found_marker") or "").lower()
    marker = (site.get("marker") or "").lower()
    if status == 0:
        return ("unknown", 0)
    if not_marker and not_marker in low:
        return ("not_found", 90)
    if marker:
        if marker in low:
            return ("found", 95)
        if status == 200:
            return ("unknown", 40)
    if status == 200:
        return ("found", 70)
    if status in (404, 410):
        return ("not_found", 85)
    if status in (401, 403, 429):
        return ("unknown", 30)
    if 300 <= status < 400:
        return ("unknown", 45)
    return ("unknown", 20)

def check_username(cfg, username, fetcher=None):
    fetcher = fetcher or fetch
    sites = cfg.get("sites") or []
    def one(site):
        url = site["url"].replace("{u}", urllib.parse.quote(username))
        resp = fetcher(cfg, url)
        state, conf = evaluate_username(site, resp.get("status", 0), body_text(resp))
        return {"site": site.get("name", url), "url": url, "status": resp.get("status", 0), "state": state, "confidence": conf}
    with concurrent.futures.ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
        results = list(pool.map(one, sites))
    results.sort(key=lambda r: (r["state"] != "found", -r["confidence"], r["site"].lower()))
    return {"module": "username", "target": username, "checked": len(sites), "found": [r for r in results if r["state"] == "found"], "unknown": [r for r in results if r["state"] == "unknown"], "results": results, "note": "status 200 without a marker can be a soft-404 false positive; verify manually"}

def doh_query(cfg, name, rtype, fetcher=None):
    fetcher = fetcher or fetch
    url = cfg["doh_url"] + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    resp = fetcher(cfg, url, headers={"Accept": "application/dns-json"})
    try:
        data = json.loads(body_text(resp) or "{}")
    except Exception:
        return []
    return parse_doh(data)

def parse_doh(data):
    out = []
    for ans in data.get("Answer", []) or []:
        out.append({"name": ans.get("name", ""), "type": ans.get("type"), "ttl": ans.get("TTL"), "data": ans.get("data", "")})
    return out

def dns_records(cfg, domain):
    records = {}
    for rtype in ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA"]:
        try:
            records[rtype] = doh_query(cfg, domain, rtype)
        except Exception as e:
            records[rtype] = [{"error": str(e)}]
    return records

def whois_query(cfg, domain):
    server = cfg["whois_server"]
    text = ""
    for _ in range(3):
        try:
            with socket.create_connection((server, int(cfg["whois_port"])), timeout=cfg["timeout"]) as sock:
                sock.sendall((domain + "\r\n").encode())
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                text = b"".join(chunks).decode("utf-8", "ignore")
        except Exception as e:
            return {"error": str(e), "raw": text}
        m = re.search(r"(?:refer|whois|Registrar WHOIS Server):\s*(\S+)", text, re.I)
        if m and m.group(1).lower() != server.lower() and "iana" in server:
            server = m.group(1).strip()
            continue
        break
    return {"server": server, "fields": parse_whois(text), "raw": text[:8000]}

def parse_whois(text):
    fields = {}
    keys = ["registrar", "creation date", "created", "updated date", "registry expiry date", "expiry date", "registrant organization", "registrant country", "name server", "domain status"]
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if k in keys:
            fields.setdefault(k, []).append(v.strip())
    return fields

def tls_info(cfg, host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=cfg["timeout"]) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                der = ssock.getpeercert(binary_form=True)
        return parse_cert(cert, der)
    except Exception as e:
        return {"error": str(e)}

def parse_cert(cert, der=b""):
    def flat(items):
        out = {}
        for group in items or []:
            for k, v in group:
                out[k] = v
        return out
    sans = [v for k, v in (cert.get("subjectAltName") or []) if k == "DNS"]
    return {"subject": flat(cert.get("subject")), "issuer": flat(cert.get("issuer")), "sans": sans, "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"), "serial": cert.get("serialNumber"), "sha256": hashlib.sha256(der).hexdigest() if der else None}

def header_grade(headers):
    low = {k.lower(): v for k, v in (headers or {}).items()}
    checks = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy"
    }
    present = [label for key, label in checks.items() if key in low]
    missing = [label for key, label in checks.items() if key not in low]
    score = len(present)
    grade = ["F", "E", "D", "C", "B", "A", "A+"][score]
    leaks = {k: low[k] for k in ["server", "x-powered-by", "x-aspnet-version"] if k in low}
    return {"grade": grade, "score": score, "present": present, "missing": missing, "leaks": leaks}

def tech_fingerprint(cfg, headers, text):
    hay = (" ".join(str(k) + " " + str(v) for k, v in (headers or {}).items()) + " " + (text or "")).lower()
    found = []
    for tech, markers in (cfg.get("tech_markers") or {}).items():
        if any(m.lower() in hay for m in markers):
            found.append(tech)
    return found

def crtsh_subdomains(cfg, domain, fetcher=None):
    fetcher = fetcher or fetch
    url = cfg["crtsh_url"].replace("{domain}", urllib.parse.quote(domain))
    resp = fetcher(cfg, url)
    try:
        data = json.loads(body_text(resp) or "[]")
    except Exception:
        return []
    return parse_crtsh(data, domain)

def parse_crtsh(data, domain):
    subs = set()
    for row in data or []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain.lower()):
                subs.add(name)
    return sorted(subs)

def brute_subdomains(cfg, domain):
    words = cfg.get("subdomain_words") or []
    def one(word):
        host = word + "." + domain
        try:
            ip = socket.gethostbyname(host)
            return {"host": host, "ip": ip}
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
        return [r for r in pool.map(one, words) if r]

def domain_scan(cfg, domain):
    domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    result = {"module": "domain", "target": domain, "dns": dns_records(cfg, domain), "whois": whois_query(cfg, domain), "tls": tls_info(cfg, domain)}
    resp = fetch(cfg, "https://" + domain + "/")
    if resp["status"] == 0:
        resp = fetch(cfg, "http://" + domain + "/")
    text = body_text(resp)
    result["http"] = {"status": resp["status"], "final_url": resp["url"], "headers": resp["headers"], "security": header_grade(resp["headers"]), "tech": tech_fingerprint(cfg, resp["headers"], text)}
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    result["http"]["title"] = html.unescape(title.group(1).strip())[:200] if title else None
    for name in ["robots.txt", "sitemap.xml"]:
        r = fetch(cfg, "https://" + domain + "/" + name)
        result[name] = {"status": r["status"], "preview": body_text(r)[:1500]}
    result["subdomains_ct"] = crtsh_subdomains(cfg, domain)
    result["subdomains_brute"] = brute_subdomains(cfg, domain)
    return result

def ip_scan(cfg, ip, scan_ports=False):
    result = {"module": "ip", "target": ip}
    try:
        result["reverse_dns"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        result["reverse_dns"] = None
    resp = fetch(cfg, cfg["ip_geo_url"].replace("{ip}", urllib.parse.quote(ip)))
    try:
        result["geo"] = json.loads(body_text(resp) or "{}")
    except Exception:
        result["geo"] = {"error": "geo lookup failed"}
    result["links"] = {"shodan": "https://www.shodan.io/host/" + ip, "censys": "https://search.censys.io/hosts/" + ip, "virustotal": "https://www.virustotal.com/gui/ip-address/" + ip, "abuseipdb": "https://www.abuseipdb.com/check/" + ip}
    if scan_ports:
        result["ports"] = port_scan(cfg, ip)
    return result

def port_scan(cfg, ip):
    ports = cfg.get("common_ports") or []
    def one(port):
        time.sleep(float(cfg.get("port_scan_delay", 0)))
        try:
            with socket.create_connection((ip, int(port)), timeout=min(3, cfg["timeout"])) as sock:
                sock.settimeout(1.5)
                banner = ""
                try:
                    banner = sock.recv(256).decode("utf-8", "ignore").strip()[:200]
                except Exception:
                    banner = ""
                return {"port": int(port), "state": "open", "banner": banner}
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
        return [r for r in pool.map(one, ports) if r]

def email_scan(cfg, email):
    email = email.strip().lower()
    valid = bool(re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", email))
    result = {"module": "email", "target": email, "valid_format": valid}
    if not valid:
        return result
    local, domain = email.split("@", 1)
    result["local"] = local
    result["domain"] = domain
    result["mx"] = doh_query(cfg, domain, "MX")
    result["domain_a"] = doh_query(cfg, domain, "A")
    digest = hashlib.md5(email.encode()).hexdigest()
    resp = fetch(cfg, cfg["gravatar_url"].replace("{hash}", digest), method="HEAD")
    result["gravatar"] = {"hash": digest, "exists": resp["status"] == 200, "url": "https://www.gravatar.com/" + digest}
    result["username_guess"] = local
    result["search_links"] = ["https://www.google.com/search?q=" + urllib.parse.quote('"' + email + '"'), "https://haveibeenpwned.com/account/" + urllib.parse.quote(email), "https://psbdmp.ws/api/search/" + urllib.parse.quote(email)]
    result["note"] = "breach databases need their own account/key; links only, nothing scraped"
    return result

def phone_scan(cfg, number):
    raw = number.strip()
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("00"):
        digits = digits[2:]
    prefixes = cfg.get("phone_prefixes") or {}
    country = None
    code = None
    for length in (3, 2, 1):
        cand = digits[:length]
        if cand in prefixes:
            code = cand
            country = prefixes[cand]
            break
    national = digits[len(code):] if code else digits
    return {"module": "phone", "target": raw, "digits": digits, "country_code": code, "country": country, "national": national, "e164": "+" + digits if digits else None, "search_links": ["https://www.google.com/search?q=" + urllib.parse.quote('"' + raw + '"'), "https://www.google.com/search?q=" + urllib.parse.quote('"' + digits + '"')], "note": "prefix table is basic and config-driven; operator lookup needs a paid API"}

def identify_hash(value):
    value = value.strip()
    out = []
    if re.fullmatch(r"[a-fA-F0-9]+", value):
        table = {32: ["MD5", "NTLM"], 40: ["SHA-1", "RIPEMD-160"], 56: ["SHA-224"], 64: ["SHA-256", "SHA3-256", "BLAKE2s"], 96: ["SHA-384"], 128: ["SHA-512", "SHA3-512", "BLAKE2b"]}
        out = table.get(len(value), [])
    if value.startswith("$2a$") or value.startswith("$2b$") or value.startswith("$2y$"):
        out = ["bcrypt"]
    if value.startswith("$argon2"):
        out = ["Argon2"]
    if value.startswith("$6$"):
        out = ["SHA-512 crypt"]
    if value.startswith("$1$"):
        out = ["MD5 crypt"]
    return {"module": "hash", "target": value, "length": len(value), "candidates": out}

ENTITY_PATTERNS = {
    "emails": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "urls": r"https?://[^\s\"'<>]+",
    "ips": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "domains": r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ro|eu|info|xyz|onion|gov|edu|co|dev|app)\b",
    "btc": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    "eth": r"\b0x[a-fA-F0-9]{40}\b"
}

def extract_entities(text):
    found = {}
    for name, pattern in ENTITY_PATTERNS.items():
        vals = sorted(set(re.findall(pattern, text or "")))
        if name == "ips":
            clean = []
            for v in vals:
                try:
                    ipaddress.ip_address(v)
                    clean.append(v)
                except Exception:
                    pass
            vals = clean
        found[name] = vals
    return found

def extract_strings(data, min_len=5):
    return re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data or b"")

def jpeg_exif_gps(data):
    if not data or data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        size = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        segment = data[pos + 4:pos + 2 + size]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            return parse_tiff_gps(segment[6:])
        pos += 2 + size
    return None

def parse_tiff_gps(tiff):
    try:
        endian = "<" if tiff[:2] == b"II" else ">"
        def u16(off):
            return struct.unpack(endian + "H", tiff[off:off + 2])[0]
        def u32(off):
            return struct.unpack(endian + "I", tiff[off:off + 4])[0]
        def entries(off):
            count = u16(off)
            out = {}
            for i in range(count):
                e = off + 2 + i * 12
                out[u16(e)] = (u16(e + 2), u32(e + 4), tiff[e + 8:e + 12], u32(e + 8))
            return out
        def rationals(off, count):
            vals = []
            for i in range(count):
                num = u32(off + i * 8)
                den = u32(off + i * 8 + 4)
                vals.append(num / den if den else 0)
            return vals
        ifd0 = entries(u32(4))
        if 0x8825 not in ifd0:
            return None
        gps = entries(ifd0[0x8825][3])
        def coord(tag, ref_tag):
            if tag not in gps:
                return None
            vals = rationals(gps[tag][3], 3)
            dec = vals[0] + vals[1] / 60 + vals[2] / 3600
            ref = gps.get(ref_tag, (2, 2, b"N\x00\x00\x00", 0))[2][:1].decode("ascii", "ignore")
            if ref in ("S", "W"):
                dec = -dec
            return round(dec, 6)
        lat = coord(2, 1)
        lon = coord(4, 3)
        if lat is None or lon is None:
            return None
        return {"lat": lat, "lon": lon, "maps": "https://www.google.com/maps?q=%s,%s" % (lat, lon)}
    except Exception:
        return None

def file_scan(path):
    with open(path, "rb") as f:
        data = f.read()
    strings = [s.decode("ascii", "ignore") for s in extract_strings(data)]
    text = "\n".join(strings)
    return {"module": "file", "target": path, "size": len(data), "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest(), "strings_count": len(strings), "entities": extract_entities(text), "exif_gps": jpeg_exif_gps(data), "magic": data[:16].hex()}

def url_scan(cfg, url):
    if "://" not in url:
        url = "http://" + url
    chain = []
    current = url
    for _ in range(10):
        resp = fetch(cfg, current, follow=False)
        chain.append({"url": current, "status": resp["status"]})
        loc = resp["headers"].get("Location") or resp["headers"].get("location")
        if resp["status"] in (301, 302, 303, 307, 308) and loc:
            current = urllib.parse.urljoin(current, loc)
            continue
        break
    return {"module": "url", "target": url, "chain": chain, "final": current, "safety": url_safety(url), "final_safety": url_safety(current)}

def url_safety(url):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    issues = []
    if "@" in (parsed.netloc or ""):
        issues.append("at-sign trick: real host is after the @")
    try:
        ipaddress.ip_address(host)
        issues.append("host is a raw IP address")
    except Exception:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        try:
            decoded = host.encode().decode("idna")
        except Exception:
            decoded = host
        issues.append("punycode host decodes to: " + decoded)
    if any(ord(c) > 127 for c in host):
        issues.append("non-ascii characters in host, possible homoglyph")
    if parsed.scheme == "http":
        issues.append("plain http, no TLS")
    if len(host.split(".")) > 4:
        issues.append("many subdomains, can hide the real domain")
    return {"host": host, "scheme": parsed.scheme, "issues": issues}

def make_dorks(cfg, target, kind="domain"):
    templates = (cfg.get("dork_templates") or {}).get(kind) or []
    queries = [t.replace("{target}", target) for t in templates]
    engines = {"google": "https://www.google.com/search?q=", "bing": "https://www.bing.com/search?q=", "duckduckgo": "https://duckduckgo.com/?q="}
    return {"module": "dorks", "target": target, "kind": kind, "queries": [{"query": q, "links": {name: base + urllib.parse.quote(q) for name, base in engines.items()}} for q in queries]}

def new_case(name):
    return {"name": name, "created": now_iso(), "findings": []}

def add_finding(case, finding):
    entry = dict(finding)
    entry["at"] = now_iso()
    case.setdefault("findings", []).append(entry)
    return case

def save_case(cfg, case, path=None):
    os.makedirs(cfg["cases_dir"], exist_ok=True)
    if not path:
        safe = re.sub(r"[^a-zA-Z0-9_-]+", "-", case.get("name", "case")).strip("-") or "case"
        path = os.path.join(cfg["cases_dir"], safe + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(case, f, ensure_ascii=False, indent=1, default=str)
    return path

def load_case(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def case_entities(case):
    text = json.dumps(case, ensure_ascii=False, default=str)
    return extract_entities(text)

def report_markdown(case):
    lines = ["# Case: " + str(case.get("name", "case")), "", "Created: " + str(case.get("created", "")), ""]
    for finding in case.get("findings", []):
        lines.append("## " + str(finding.get("module", "finding")) + " - " + str(finding.get("target", "")))
        lines.append("")
        lines.append("At: " + str(finding.get("at", "")))
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(finding, ensure_ascii=False, indent=1, default=str)[:6000])
        lines.append("```")
        lines.append("")
    lines.append("## Entities")
    lines.append("")
    for name, vals in case_entities(case).items():
        if vals:
            lines.append("- " + name + ": " + ", ".join(vals[:40]))
    return "\n".join(lines) + "\n"

def report_html(case):
    md = report_markdown(case)
    return "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>killsis-osint case</title><style>body{background:black;color:lime;font-family:monospace;margin:40px}pre{white-space:pre-wrap}</style></head><body><pre>" + html.escape(md) + "</pre></body></html>\n"

AI_SYSTEM_RO = "Esti un analist OSINT defensiv. Analizezi doar date din surse publice primite in mesaj. Rezumă ce s-a gasit, separa faptele de presupuneri, semnaleaza false positive posibile, propune pasi urmatori legali si siguri. Nu inventa date, nu cere parole, nu ajuta la hartuire sau doxxing. Raspunde in romana, structurat: Rezumat / Fapte / Piste / Pasi urmatori / Riscuri."
AI_SYSTEM_EN = "You are a defensive OSINT analyst. Analyze only the public-source data given. Separate facts from guesses, flag possible false positives, suggest legal safe next steps. Never invent data, never ask for credentials, never help harassment or doxxing. Reply structured: Summary / Facts / Leads / Next steps / Risks."

def ai_system(cfg):
    return AI_SYSTEM_RO if (cfg.get("ai") or {}).get("language") == "ro" else AI_SYSTEM_EN

def build_ai_payload(cfg, findings):
    ai = cfg.get("ai") or {}
    text = json.dumps(findings, ensure_ascii=False, default=str)[:24000]
    messages = [{"role": "system", "content": ai_system(cfg)}, {"role": "user", "content": "Analizeaza aceste rezultate OSINT:\n" + text}]
    if ai.get("provider") == "openai":
        return {"model": ai.get("model", "gpt-4o-mini"), "messages": messages, "temperature": ai.get("temperature", 0.3)}
    return {"model": ai.get("model", "killsis-osint"), "messages": messages, "stream": False, "options": {"temperature": ai.get("temperature", 0.3)}}

def ai_analyze(cfg, findings, fetcher=None):
    fetcher = fetcher or fetch
    ai = cfg.get("ai") or {}
    payload = build_ai_payload(cfg, findings)
    data = json.dumps(payload).encode()
    if ai.get("provider") == "openai":
        key = os.environ.get(ai.get("api_key_env", "OPENAI_API_KEY"), "")
        if not key:
            return {"ok": False, "error": "no API key in env " + ai.get("api_key_env", "OPENAI_API_KEY") + "; tool works fine without AI, run: ai setup"}
        url = ai.get("openai_url", "").rstrip("/") + "/chat/completions"
        resp = fetcher(cfg, url, method="POST", data=data, headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
    else:
        url = ai.get("ollama_url", "").rstrip("/") + "/api/chat"
        resp = fetcher(cfg, url, method="POST", data=data, headers={"Content-Type": "application/json"})
    if resp.get("status") != 200:
        return {"ok": False, "error": "AI endpoint not reachable (status %s). Everything else works without AI. Run: ai setup" % resp.get("status"), "detail": body_text(resp)[:300]}
    try:
        parsed = json.loads(body_text(resp))
    except Exception:
        return {"ok": False, "error": "AI returned invalid JSON"}
    if ai.get("provider") == "openai":
        try:
            return {"ok": True, "text": parsed["choices"][0]["message"]["content"]}
        except Exception:
            return {"ok": False, "error": "unexpected OpenAI response shape"}
    msg = parsed.get("message") or {}
    return {"ok": True, "text": msg.get("content", "")}

def ai_setup_text(cfg):
    ai = cfg.get("ai") or {}
    return "\n".join([
        "AI is optional. Every module works without it.",
        "",
        "Local GGUF model with Ollama:",
        "1. Install Ollama from https://ollama.com/download",
        "2. ollama pull qwen2.5:7b        (4.7GB, good)  or  qwen2.5:3b  (1.9GB, weaker PC)  or  qwen2.5:14b (9GB, strong PC)",
        "3. ollama create killsis-osint -f killsis-osint.Modelfile",
        "4. python3 osint.py ai analyze cases/<case>.json",
        "",
        "Or any OpenAI-compatible endpoint: set ai.provider to openai in config.json,",
        "ai.openai_url to the endpoint, ai.model to the model name, and export " + ai.get("api_key_env", "OPENAI_API_KEY") + "=<key>.",
        "Never put the key in config or git."
    ])

def doctor(cfg):
    checks = []
    try:
        socket.gethostbyname("example.com")
        checks.append({"check": "dns", "ok": True})
    except Exception as e:
        checks.append({"check": "dns", "ok": False, "detail": str(e)})
    resp = fetch(cfg, "https://example.com/")
    checks.append({"check": "https", "ok": resp["status"] == 200, "detail": resp["status"]})
    checks.append({"check": "sites_loaded", "ok": len(cfg.get("sites") or []) >= 100, "detail": len(cfg.get("sites") or [])})
    ai = cfg.get("ai") or {}
    if ai.get("provider") == "openai":
        checks.append({"check": "ai_key_env", "ok": bool(os.environ.get(ai.get("api_key_env", ""))), "detail": ai.get("api_key_env")})
    else:
        resp = fetch(cfg, ai.get("ollama_url", "").rstrip("/") + "/api/tags")
        checks.append({"check": "ollama", "ok": resp["status"] == 200, "detail": resp["status"], "note": "optional"})
    return {"module": "doctor", "checks": checks}

def print_result(result):
    print(json.dumps(result, ensure_ascii=False, indent=1, default=str))

def maybe_ai(cfg, result, use_ai):
    if use_ai:
        print("\n--- AI analysis ---")
        out = ai_analyze(cfg, result)
        print(out.get("text") if out.get("ok") else out.get("error"))
    return result

def run_module(cfg, name, target, args):
    if name == "username":
        return check_username(cfg, target)
    if name == "domain":
        return domain_scan(cfg, target)
    if name == "ip":
        return ip_scan(cfg, target, scan_ports=getattr(args, "ports", False))
    if name == "email":
        return email_scan(cfg, target)
    if name == "phone":
        return phone_scan(cfg, target)
    if name == "hash":
        return identify_hash(target)
    if name == "file":
        return file_scan(target)
    if name == "url":
        return url_scan(cfg, target)
    if name == "dorks":
        return make_dorks(cfg, target, getattr(args, "kind", "domain"))
    raise ValueError("unknown module " + name)

def interactive(cfg):
    print("killsis-osint")
    print("Public sources only. Respect ToS and rate limits. No harassment, no doxxing. Authorized research only.")
    case = new_case(input("case name [default]: ").strip() or "default")
    modules = ["username", "domain", "ip", "email", "phone", "hash", "file", "url", "dorks"]
    while True:
        print("")
        for i, name in enumerate(modules, 1):
            print(str(i) + ") " + name)
        print("10) ai analyze case")
        print("11) export report")
        print("12) doctor")
        print("0) quit")
        choice = input("> ").strip()
        if choice == "0":
            path = save_case(cfg, case)
            print("saved " + path)
            return
        if choice == "10":
            out = ai_analyze(cfg, case)
            print(out.get("text") if out.get("ok") else out.get("error"))
            continue
        if choice == "11":
            path = save_case(cfg, case)
            md = path.replace(".json", ".md")
            with open(md, "w", encoding="utf-8") as f:
                f.write(report_markdown(case))
            print("saved " + path + " and " + md)
            continue
        if choice == "12":
            print_result(doctor(cfg))
            continue
        try:
            name = modules[int(choice) - 1]
        except Exception:
            print("bad choice")
            continue
        target = input(name + " target: ").strip()
        if not target:
            continue
        args = argparse.Namespace(ports=False, kind="domain")
        if name == "ip":
            args.ports = input("scan common ports? only own/authorized [y/N]: ").strip().lower() == "y"
        if name == "dorks":
            args.kind = input("kind domain/person/company [domain]: ").strip() or "domain"
        result = run_module(cfg, name, target, args)
        print_result(result)
        add_finding(case, result)
        if input("AI analysis? [y/N]: ").strip().lower() == "y":
            maybe_ai(cfg, result, True)

def main(argv=None):
    parser = argparse.ArgumentParser(prog="killsis-osint")
    parser.add_argument("--config", default=None)
    sub = parser.add_subparsers(dest="cmd")
    for name in ["username", "domain", "email", "phone", "hash", "file", "url"]:
        p = sub.add_parser(name)
        p.add_argument("target")
        p.add_argument("--ai", action="store_true")
        p.add_argument("--case", default=None)
    p = sub.add_parser("ip")
    p.add_argument("target")
    p.add_argument("--ports", action="store_true")
    p.add_argument("--ai", action="store_true")
    p.add_argument("--case", default=None)
    p = sub.add_parser("dorks")
    p.add_argument("target")
    p.add_argument("--kind", default="domain", choices=["domain", "person", "company"])
    p.add_argument("--ai", action="store_true")
    p.add_argument("--case", default=None)
    p = sub.add_parser("entities")
    p.add_argument("target", help="text or file path")
    p = sub.add_parser("report")
    p.add_argument("case")
    p.add_argument("--html", action="store_true")
    p = sub.add_parser("ai")
    p.add_argument("action", choices=["analyze", "setup"])
    p.add_argument("case", nargs="?")
    sub.add_parser("doctor")
    sub.add_parser("menu")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    if not args.cmd or args.cmd == "menu":
        interactive(cfg)
        return 0
    if args.cmd == "doctor":
        print_result(doctor(cfg))
        return 0
    if args.cmd == "entities":
        text = args.target
        if os.path.exists(args.target):
            with open(args.target, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        print_result(extract_entities(text))
        return 0
    if args.cmd == "report":
        case = load_case(args.case)
        out = args.case.rsplit(".", 1)[0] + (".html" if args.html else ".md")
        with open(out, "w", encoding="utf-8") as f:
            f.write(report_html(case) if args.html else report_markdown(case))
        print("saved " + out)
        return 0
    if args.cmd == "ai":
        if args.action == "setup":
            print(ai_setup_text(cfg))
            return 0
        if not args.case:
            print("usage: ai analyze <case.json>")
            return 2
        out = ai_analyze(cfg, load_case(args.case))
        print(out.get("text") if out.get("ok") else out.get("error"))
        return 0 if out.get("ok") else 2
    result = run_module(cfg, args.cmd, args.target, args)
    print_result(result)
    if getattr(args, "case", None):
        case = load_case(args.case) if os.path.exists(args.case) else new_case(os.path.basename(args.case).rsplit(".", 1)[0])
        add_finding(case, result)
        print("saved " + save_case(cfg, case, args.case))
    maybe_ai(cfg, result, getattr(args, "ai", False))
    return 0

if __name__ == "__main__":
    sys.exit(main())
