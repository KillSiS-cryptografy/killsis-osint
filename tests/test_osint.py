#!/usr/bin/env python3
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import osint

passed = 0

def check(name, cond):
    global passed
    assert cond, name
    passed += 1
    print("ok " + name)

def main():
    cfg = osint.load_config()
    check("config sites 100+", len(cfg["sites"]) >= 100)
    check("username found marker", osint.evaluate_username({"marker": "profile"}, 200, "my profile page") == ("found", 95))
    check("username soft404 unknown", osint.evaluate_username({"marker": "profile"}, 200, "nothing here")[0] == "unknown")
    check("username not found marker", osint.evaluate_username({"not_found_marker": "no such user"}, 200, "No such user")[0] == "not_found")
    check("username 404", osint.evaluate_username({}, 404, "")[0] == "not_found")
    check("username blocked unknown", osint.evaluate_username({}, 403, "")[0] == "unknown")
    fake_cfg = dict(cfg)
    fake_cfg["sites"] = [{"name": "A", "url": "https://a.test/{u}"}, {"name": "B", "url": "https://b.test/{u}"}]
    fake_cfg["workers"] = 2
    def fake_fetch(c, url, **kw):
        if "a.test" in url:
            return {"status": 200, "url": url, "headers": {}, "body": b"hello"}
        return {"status": 404, "url": url, "headers": {}, "body": b""}
    res = osint.check_username(fake_cfg, "killsis", fetcher=fake_fetch)
    check("username fake fetch", res["checked"] == 2 and len(res["found"]) == 1 and res["found"][0]["site"] == "A")
    doh = osint.parse_doh({"Answer": [{"name": "x.ro.", "type": 1, "TTL": 300, "data": "1.2.3.4"}]})
    check("doh parse", doh[0]["data"] == "1.2.3.4" and doh[0]["ttl"] == 300)
    who = osint.parse_whois("Registrar: Test SRL\nCreation Date: 2020-01-01\nName Server: ns1.x.ro\n")
    check("whois parse", who["registrar"] == ["Test SRL"] and who["name server"] == ["ns1.x.ro"])
    cert = osint.parse_cert({"subject": ((("commonName", "x.ro"),),), "issuer": ((("organizationName", "Test CA"),),), "subjectAltName": (("DNS", "x.ro"), ("DNS", "www.x.ro")), "notAfter": "Jan 1 2030"}, b"der")
    check("cert parse", cert["sans"] == ["x.ro", "www.x.ro"] and cert["issuer"]["organizationName"] == "Test CA" and len(cert["sha256"]) == 64)
    grade = osint.header_grade({"Strict-Transport-Security": "max-age=1", "Server": "nginx"})
    check("header grade", grade["grade"] == "E" and grade["leaks"]["server"] == "nginx" and "CSP" in grade["missing"])
    check("tech fingerprint", "WordPress" in osint.tech_fingerprint(cfg, {}, "see wp-content/themes"))
    subs = osint.parse_crtsh([{"name_value": "www.x.ro\n*.api.x.ro\nother.com"}], "x.ro")
    check("crtsh parse", subs == ["api.x.ro", "www.x.ro"])
    check("hash sha256 id", "SHA-256" in osint.identify_hash("a" * 64)["candidates"])
    check("hash md5 id", "MD5" in osint.identify_hash("b" * 32)["candidates"])
    check("hash bcrypt id", osint.identify_hash("$2b$12$abcdef")["candidates"] == ["bcrypt"])
    phone = osint.phone_scan(cfg, "+40 712 345 678")
    check("phone ro", phone["country"] == "Romania" and phone["national"] == "712345678")
    ent = osint.extract_entities("mail a@b.ro ip 8.8.8.8 bad 999.1.1.1 site https://x.ro/p eth 0x" + "a" * 40)
    check("entities", ent["emails"] == ["a@b.ro"] and ent["ips"] == ["8.8.8.8"] and len(ent["eth"]) == 1)
    dorks = osint.make_dorks(cfg, "x.ro", "domain")
    check("dorks", any("site:x.ro" in q["query"] for q in dorks["queries"]) and "google" in dorks["queries"][0]["links"])
    safety = osint.url_safety("http://google.com@evil.ro/login")
    check("url at trick", any("at-sign" in i for i in safety["issues"]) and safety["host"] == "evil.ro")
    check("url ip host", any("raw IP" in i for i in osint.url_safety("https://1.2.3.4/x")["issues"]))
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "f.bin")
        with open(p, "wb") as f:
            f.write(b"\x7fELF hello killsis contact a@b.ro https://x.ro " + bytes(range(64)))
        fs = osint.file_scan(p)
        check("file scan", fs["size"] > 50 and fs["entities"]["emails"] == ["a@b.ro"] and len(fs["sha256"]) == 64)
        case = osint.new_case("test")
        osint.add_finding(case, {"module": "username", "target": "killsis", "found": []})
        cfg2 = dict(cfg)
        cfg2["cases_dir"] = tmp
        saved = osint.save_case(cfg2, case)
        loaded = osint.load_case(saved)
        check("case roundtrip", loaded["findings"][0]["target"] == "killsis")
        md = osint.report_markdown(loaded)
        check("report md", "Case: test" in md and "username" in md)
        check("report html escaped", "<pre>" in osint.report_html(loaded))
    payload = osint.build_ai_payload(cfg, {"x": 1})
    check("ai payload ollama", payload["model"] == "killsis-osint" and payload["messages"][0]["role"] == "system")
    def dead_fetch(c, url, **kw):
        return {"status": 0, "url": url, "headers": {}, "body": b"", "error": "refused"}
    out = osint.ai_analyze(cfg, {"x": 1}, fetcher=dead_fetch)
    check("ai graceful no endpoint", out["ok"] is False and "without AI" in out["error"])
    def good_fetch(c, url, **kw):
        body = json.dumps({"message": {"content": "rezumat ok"}}).encode()
        return {"status": 200, "url": url, "headers": {}, "body": body}
    out2 = osint.ai_analyze(cfg, {"x": 1}, fetcher=good_fetch)
    check("ai ollama parse", out2["ok"] and out2["text"] == "rezumat ok")
    check("ai setup text", "ollama pull" in osint.ai_setup_text(cfg))
    check("exif none on junk", osint.jpeg_exif_gps(b"not jpeg") is None)
    print(str(passed) + " passed")

if __name__ == "__main__":
    main()
