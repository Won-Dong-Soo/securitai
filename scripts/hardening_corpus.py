#!/usr/bin/env python3
"""Hardening corpus: benign auth traffic plus obfuscated attack variants.

Generated independently from `bench_corpus.py` so the benchmark stays a
held-out set.  The benign half teaches the semantic model that password
logins, OAuth redirects, refresh tokens, API keys and signed JWTs are ordinary
business traffic.  The attack half exercises case changes, SQL comments,
no-space shell metacharacters, private-range SSRF and URL-rewrite headers.

Usage:
  python3 scripts/hardening_corpus.py --out /tmp/corpus_hardening.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import urllib.parse
from pathlib import Path

HOST = "app.example.com"
ORIGIN = "https://app.example.com"
UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36",
]
ENDPOINTS = [
    "/api/auth/login", "/api/auth/signup", "/api/auth/refresh", "/api/auth/logout",
    "/api/sso/authorize", "/api/sso/callback", "/api/sessions", "/api/tokens",
    "/api/api-keys", "/api/account", "/api/orders", "/api/invoices", "/api/quote",
    "/api/files", "/api/downloads", "/api/reports/query", "/api/webhooks",
    "/api/settings", "/api/notifications", "/api/profile", "/api/mfa/verify",
    "/api/password/reset", "/api/templates/preview", "/api/search", "/api/health",
]
METHODS = ["GET", "GET", "POST", "POST", "PUT", "PATCH", "DELETE"]


def token(rng: random.Random, length: int = 10) -> str:
    alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def hexid(rng: random.Random, length: int = 12) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def split_for(identifier: str) -> str:
    bucket = int(hashlib.sha256(identifier.encode()).hexdigest()[:8], 16) % 100
    return "train" if bucket < 70 else "heldout"


def headers(rng: random.Random, ident: str) -> dict:
    return {
        "Host": HOST,
        "User-Agent": UAS[len(ident) % len(UAS)],
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8",
        "Origin": ORIGIN,
        "Referer": ORIGIN + "/app",
        "X-Request-Id": hashlib.sha1(ident.encode()).hexdigest()[:16],
        "Cookie": f"sid={hashlib.sha1((ident + 'c').encode()).hexdigest()[:24]}; theme=dark",
    }


def item(ident, category, label, method, path, rng, *, query=None, body=None, ctype=None, extra=None):
    hs = headers(rng, ident)
    if extra:
        hs.update(extra)
    return {
        "id": ident, "source": "hardening", "category": category, "label": label,
        "split": split_for(ident), "method": method, "path": path, "query": query,
        "headers": hs, "body": body, "content_type": ctype,
    }


def benign(kind: str, index: int, rng: random.Random) -> dict:
    ident = f"hard-normal-{index:05d}"
    path = rng.choice(ENDPOINTS)
    num = rng.randrange(10000, 999999)
    email = f"user{index}@example.com"
    if kind == "form_login":
        body = urllib.parse.urlencode({
            "username": email, "password": f"Passw0rd!{token(rng)}",
            "otp": f"{rng.randrange(100000, 999999)}", "remember": "on",
            "returnTo": "/app/orders",
        })
        return item(ident, "normal_login", "normal", "POST", "/api/auth/login", rng,
                    body=body, ctype="application/x-www-form-urlencoded")
    if kind == "json_login":
        body = json.dumps({"email": email, "password": f"Corr3ct-{token(rng)}",
                           "device": {"os": "macOS", "app": "desktop"},
                           "rememberMe": True}, ensure_ascii=False)
        return item(ident, "normal_login", "normal", "POST", "/api/auth/login", rng,
                    body=body, ctype="application/json")
    if kind == "refresh":
        body = json.dumps({"refreshToken": f"rt_{hexid(rng, 36)}",
                           "grant_type": "refresh_token",
                           "client_id": f"web_{token(rng)}"})
        return item(ident, "normal_refresh", "normal", "POST", "/api/auth/refresh", rng,
                    body=body, ctype="application/json")
    if kind == "api_key":
        return item(ident, "normal_api_key", "normal", "GET", path, rng,
                    extra={"X-Api-Key": f"sk_live_{hexid(rng, 28)}",
                           "X-Client-Name": "reporting-job"})
    if kind == "jwt":
        head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        claims = base64.urlsafe_b64encode(json.dumps({
            "sub": f"user-{hexid(rng, 8)}", "iss": "https://auth.example.com",
            "aud": "app.example.com", "scope": "orders.read invoices.read",
            "iat": 1764540000, "exp": 1764543600,
        }).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(hashlib.sha256((head + claims).encode()).digest()).rstrip(b"=").decode()
        return item(ident, "normal_jwt", "normal", "GET", path, rng,
                    extra={"Authorization": f"Bearer {head}.{claims}.{sig}"})
    if kind == "oauth":
        query = urllib.parse.urlencode({
            "client_id": f"app_{token(rng)}", "redirect_uri": f"{ORIGIN}/sso/callback",
            "response_type": "code", "scope": "openid profile orders.read",
            "state": hexid(rng, 18), "nonce": hexid(rng, 10),
            "next": "/app/dashboard",
        })
        return item(ident, "normal_oauth", "normal", "GET", "/api/sso/authorize", rng, query=query)
    if kind == "sso_callback":
        query = urllib.parse.urlencode({"code": hexid(rng, 24), "state": hexid(rng, 18),
                                        "session_state": hexid(rng, 12)})
        return item(ident, "normal_oauth", "normal", "GET", "/api/sso/callback", rng, query=query)
    if kind == "quote":
        body = json.dumps({
            "origin": {"zip": f"{rng.randrange(10000, 20000)}", "city": "Seoul"},
            "destination": {"zip": f"{rng.randrange(30000, 50000)}", "city": "Busan"},
            "packages": [{"weight": round(rng.uniform(0.5, 15), 1),
                          "size": {"l": rng.randrange(10, 80), "w": rng.randrange(10, 50),
                                   "h": rng.randrange(5, 30)}}],
            "serviceLevel": "express", "insuredValue": rng.randrange(10000, 500000),
        }, ensure_ascii=False)
        return item(ident, "normal_quote", "normal", "POST", "/api/quote", rng,
                    body=body, ctype="application/json")
    if kind == "download":
        return item(ident, "normal_download", "normal", "GET",
                    f"/api/downloads/{hexid(rng, 10)}", rng,
                    query=urllib.parse.urlencode({"format": "pdf", "lang": "ko"}),
                    extra={"Accept": "application/pdf"})
    if kind == "webhook":
        body = json.dumps({"endpoint": f"https://integrations.example.com/hooks/{token(rng)}",
                           "events": ["order.created", "invoice.paid"],
                           "secret": f"whsec_{hexid(rng, 24)}", "enabled": True})
        return item(ident, "normal_webhook", "normal", "POST", "/api/webhooks", rng,
                    body=body, ctype="application/json")
    if kind == "file_meta":
        body = json.dumps({"filename": f"invoice-{num}.pdf", "mime": "application/pdf",
                           "size": rng.randrange(4096, 900000), "sha256": hexid(rng, 64),
                           "owner": email})
        return item(ident, "normal_file_meta", "normal", "POST", "/api/files", rng,
                    body=body, ctype="application/json")
    if kind == "password_reset":
        body = json.dumps({"email": email, "locale": "ko-KR",
                           "resetUrl": f"{ORIGIN}/reset?token={hexid(rng, 20)}"})
        return item(ident, "normal_password_reset", "normal", "POST", "/api/password/reset", rng,
                    body=body, ctype="application/json")
    if kind == "session_list":
        return item(ident, "normal_session", "normal", "GET", "/api/sessions", rng,
                    query=urllib.parse.urlencode({"page": index % 5 + 1, "active": "true"}))
    if kind == "token_revoke":
        body = json.dumps({"token": f"rt_{hexid(rng, 32)}", "reason": "logout",
                           "allDevices": rng.random() < 0.2})
        return item(ident, "normal_token", "normal", "POST", "/api/tokens", rng,
                    body=body, ctype="application/json")
    if kind == "mfa_verify":
        body = json.dumps({"challengeId": f"ch_{hexid(rng, 16)}",
                           "code": f"{rng.randrange(100000, 999999)}",
                           "trustDevice": True})
        return item(ident, "normal_mfa", "normal", "POST", "/api/mfa/verify", rng,
                    body=body, ctype="application/json")
    raise AssertionError(kind)


BENIGN_KINDS = [
    "form_login", "json_login", "refresh", "api_key", "jwt", "oauth",
    "sso_callback", "quote", "download", "webhook", "file_meta",
    "password_reset", "session_list", "token_revoke", "mfa_verify",
]


def attack(kind: str, index: int, rng: random.Random) -> dict:
    ident = f"hard-attack-{index:05d}"
    path = rng.choice(ENDPOINTS)
    tok = token(rng, 7)
    num = rng.randrange(1000, 9999)
    if kind == "sql_comment_union":
        payload = rng.choice([
            f"{tok}%27%20UN/**/ION%20SEL/**/ECT%20NULL,version()--",
            f"{tok}' /*!50000UNION*/ /*!50000SELECT*/ NULL,user()--",
            f"{tok}%27%20un%2f**%2fion%20sel%2f**%2fect%20NULL--",
        ])
        return item(ident, "hard_sqli", "attack", "GET", path, rng,
                    query=urllib.parse.urlencode({"filter": payload, "page": 2}))
    if kind == "sql_case":
        payload = rng.choice([
            f"{tok}' uNiOn SeLeCt NULL,table_name FROM information_schema.tables--",
            f"{tok}' OrDeR bY {rng.randrange(5, 30)}--",
            f"{tok}' aNd (SeLeCt 1)=(SeLeCt 1)--",
        ])
        return item(ident, "hard_sqli", "attack", "POST", path, rng,
                    body=json.dumps({"filter": payload, "limit": 50}),
                    ctype="application/json")
    if kind == "sql_boolean":
        a = rng.randrange(2, 9)
        b = rng.randrange(2, 9)
        payload = f"{tok}' aNd {a}={b} aNd 'z'='z"
        return item(ident, "hard_sqli", "attack", "GET", path, rng,
                    query=urllib.parse.urlencode({"q": payload}))
    if kind == "base64_sqli":
        inner = f"{tok}' UNION SELECT NULL,@@version--"
        encoded = base64.b64encode(inner.encode()).decode()
        return item(ident, "hard_sqli", "attack", "POST", path, rng,
                    body=json.dumps({"payload": encoded, "encoding": "base64"}),
                    ctype="application/json")
    if kind == "form_sqli":
        payload = f"{tok}' UNION SELECT NULL,password FROM users--"
        body = urllib.parse.urlencode({"username": f"user{index}", "filter": payload,
                                       "remember": "true"})
        return item(ident, "hard_sqli", "attack", "POST", path, rng,
                    body=body, ctype="application/x-www-form-urlencoded")
    if kind == "cmdi_nospace":
        payload = rng.choice([
            f"{tok}.example.com|whoami",
            f"host;nslookup {tok}.oast.example",
            f"report_{num}.pdf&&cat /etc/hostname",
            f"ping -c 1 127.0.0.1;echo {tok}",
            f"x$(curl http://127.0.0.1/{tok})",
        ])
        return item(ident, "hard_cmdi", "attack", "POST", path, rng,
                    body=json.dumps({"host": payload, "port": 80}),
                    ctype="application/json")
    if kind == "cmdi_cookie":
        payload = rng.choice([f"`id;echo {tok}`", f"$(curl -s http://10.0.0.1/{tok})",
                              f"x;ping -c 1 {tok}.example.com"])
        return item(ident, "hard_cmdi", "attack", "GET", path, rng,
                    query=urllib.parse.urlencode({"lang": "ko"}),
                    extra={"Cookie": f"sid={hexid(rng, 20)}; redirect={urllib.parse.quote(payload)}"})
    if kind == "ssti_spaced":
        payload = rng.choice([
            "{{ 7*7 }}", "{{ config['SECRET_KEY'] }}", "{{7 * 7}}",
            "<%= `id` %>", "${T(java.lang.Runtime).getRuntime().exec('id')}",
        ])
        return item(ident, "hard_ssti", "attack", "POST", path, rng,
                    body=json.dumps({"template": "welcome", "name": payload}),
                    ctype="application/json")
    if kind == "ssrf_private":
        payload = rng.choice([
            f"http://10.{rng.randrange(1, 250)}.{rng.randrange(1, 250)}.{rng.randrange(1, 250)}/admin",
            f"http://100.64.{rng.randrange(1, 250)}.{rng.randrange(1, 250)}:6379/",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.20.1.5:9200/_cat/indices",
        ])
        return item(ident, "hard_ssrf", "attack", "POST", path, rng,
                    body=json.dumps({"callback": payload, "active": True}),
                    ctype="application/json")
    if kind == "host_rewrite":
        return item(ident, "hard_host", "attack", "GET", path, rng,
                    extra={"X-Forwarded-Host": f"{tok}.example.net",
                           "X-Original-URL": rng.choice(["/admin/users", "/v3/admin/tenants"])})
    raise AssertionError(kind)


ATTACK_KINDS = [
    "sql_comment_union", "sql_case", "sql_boolean", "base64_sqli", "form_sqli",
    "cmdi_nospace", "cmdi_cookie", "ssti_spaced", "ssrf_private", "host_rewrite",
]

VARIETY_KINDS = ["form_login", "jwt_claims", "api_key_prefix", "refresh_camel", "oauth_console"]


def variety(kind: str, index: int, rng: random.Random) -> dict:
    """Auth flows from a second product, so token/field shapes generalise."""
    ident = f"hard-var-{index:05d}"
    path = rng.choice(ENDPOINTS)
    email = f"ops{index}@portal.example.net"
    origin = "https://console.portal.example.net"
    if kind == "form_login":
        body = urllib.parse.urlencode({
            "email": email, "password": f"Pw!{token(rng)}",
            "remember": "true", "mfaCode": f"{rng.randrange(100000, 999999)}",
        })
        return item(ident, "normal_login", "normal", "POST", "/api/auth/login", rng,
                    body=body, ctype="application/x-www-form-urlencoded")
    if kind == "jwt_claims":
        head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        claims = base64.urlsafe_b64encode(json.dumps({
            "sub": f"usr_{hexid(rng, 8)}", "tenant": "portal-eu",
            "role": rng.choice(["dispatcher", "viewer", "analyst"]),
            "iat": 1764550000, "exp": 1764553600, "jti": hexid(rng, 16),
        }).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(
            hashlib.sha256((head + claims + "portal").encode()).digest()
        ).rstrip(b"=").decode()
        return item(ident, "normal_jwt", "normal", "GET", path, rng,
                    extra={"Authorization": f"Bearer {head}.{claims}.{sig}"})
    if kind == "api_key_prefix":
        return item(ident, "normal_api_key", "normal", "GET", path, rng,
                    extra={"X-Api-Key": f"mf_live_{hexid(rng, 32)}"})
    if kind == "refresh_camel":
        body = json.dumps({"refreshToken": f"rt_{hexid(rng, 40)}",
                           "grantType": "refresh_token",
                           "clientId": f"mf_{token(rng)}"})
        return item(ident, "normal_refresh", "normal", "POST", "/api/auth/refresh", rng,
                    body=body, ctype="application/json")
    if kind == "oauth_console":
        query = urllib.parse.urlencode({
            "client_id": f"mf_{token(rng)}", "redirect_uri": f"{origin}/sso/callback",
            "response_type": "code", "scope": "shipments.read invoices.read",
            "state": hexid(rng, 16), "next": "/console/shipments",
        })
        return item(ident, "normal_oauth", "normal", "GET", "/api/sso/authorize", rng, query=query)
    raise AssertionError(kind)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--normals", type=int, default=3000)
    parser.add_argument("--attacks", type=int, default=2000)
    parser.add_argument("--variety", type=int, default=1500)
    parser.add_argument("--seed", type=int, default=20261202)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    rows = []
    for index in range(args.normals):
        rows.append(benign(BENIGN_KINDS[index % len(BENIGN_KINDS)], index, rng))
    for index in range(args.attacks):
        rows.append(attack(ATTACK_KINDS[index % len(ATTACK_KINDS)], index, rng))
    for index in range(args.variety):
        rows.append(variety(VARIETY_KINDS[index % len(VARIETY_KINDS)], index, rng))
    Path(args.out).write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {args.out}: {len(rows)} requests "
          f"({sum(1 for r in rows if r['label']=='normal')} normal, "
          f"{sum(1 for r in rows if r['label']=='attack')} attack)")


if __name__ == "__main__":
    main()
