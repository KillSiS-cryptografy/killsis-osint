# killsis-osint

Terminal OSINT tool. Works fully without AI. Optionally, a local GGUF model
through Ollama (or any OpenAI-compatible endpoint) analyzes the findings.

Python standard library only. Nothing to install.

## Run

```
python3 osint.py menu
python3 osint.py username killsis10001
python3 osint.py domain example.ro
python3 osint.py ip 8.8.8.8
python3 osint.py ip 1.2.3.4 --ports
python3 osint.py email someone@example.ro
python3 osint.py phone +40712345678
python3 osint.py hash <hash>
python3 osint.py file photo.jpg
python3 osint.py url https://short.example/abc
python3 osint.py dorks example.ro --kind domain
python3 osint.py entities notes.txt
python3 osint.py doctor
```

Add `--case cases/my-case.json` to any scan to append the finding to a case
file, then:

```
python3 osint.py report cases/my-case.json
python3 osint.py report cases/my-case.json --html
python3 osint.py ai analyze cases/my-case.json
```

## Modules

- username: checks 129 sites from config, concurrent, with confidence
  scores. Status 200 without a marker can be a soft-404 false positive;
  results say so and you verify manually.
- domain: DNS over HTTPS (A/AAAA/MX/TXT/NS/CNAME/SOA/CAA), WHOIS with
  referral follow, TLS certificate and SANs, HTTP headers with a security
  grade, robots.txt, sitemap.xml, subdomains from certificate transparency
  (crt.sh) plus a wordlist DNS brute, tech fingerprint.
- ip: reverse DNS, geo/ASN, links to Shodan/Censys/VirusTotal/AbuseIPDB,
  optional connect port scan with banner grab. Only scan your own or
  authorized targets.
- email: format and MX validation, Gravatar existence, username guess,
  breach-check links. Breach databases need their own account or key;
  this tool links, it does not scrape them.
- phone: country prefix from a config table, E.164 format, search links.
  Operator lookup needs a paid API and is not included.
- hash: identify by length, charset and prefix.
- file: hashes, strings, embedded emails/URLs/IPs/wallets, JPEG EXIF GPS
  when present.
- url: redirect chain, final destination, safety checks (at-sign trick,
  raw IP host, punycode, homoglyph characters).
- dorks: Google/Bing/DuckDuckGo query generation for domain, person or
  company targets, templates in config.
- entities: pull emails, URLs, IPs, domains and crypto wallets from text.
- case/report: JSON case file, Markdown and HTML export, entity list.

## AI (optional)

Everything above works with no AI at all. With AI, findings get a summary,
leads, next steps and risk notes in Romanian (or English, config).

Local GGUF model, free:

```
ollama pull qwen2.5:7b
ollama create killsis-osint -f killsis-osint.Modelfile
python3 osint.py domain example.ro --ai
python3 osint.py ai setup
```

Weaker PC: `qwen2.5:3b` and change the FROM line in the Modelfile.
Stronger PC: `qwen2.5:14b`.

Or any OpenAI-compatible endpoint: set `ai.provider` to `openai` in
`config.json`, set `ai.openai_url` and `ai.model`, export the API key in
the env var named by `ai.api_key_env`. Never put keys in config or git.

If no AI is reachable, the tool says so plainly and keeps working.

## Config

Copy `config.example.json` to `config.json` and edit: site list, endpoints,
timeouts, workers, subdomain wordlist, ports, dork templates, phone
prefixes, AI settings. Nothing is hardcoded in the logic.

## Rules

Public sources only. Respect site terms and rate limits. No harassment, no
doxxing private people, no credential stuffing, no bypassing logins. Port
scanning only on systems you own or are authorized to test. This is a
research and defensive tool: know your own exposure before someone else
does.

## Limits

Username checks produce false positives and false negatives; confidence
scores help, manual verification decides. crt.sh and ip-api can be down or
rate-limited. WHOIS data is often redacted. Phone parsing is prefix-level.
The AI summarizes what the modules found; it can still be wrong, so check
its claims against the raw findings in the case file.
