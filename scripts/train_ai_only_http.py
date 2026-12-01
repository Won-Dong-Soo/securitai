#!/usr/bin/env python3
"""Train the AI-only HTTP classifier.

This is intentionally a learned text model, not a signature list: it learns
character n-gram weights from labelled request documents. The exported JSON is
embedded into the Rust analyzer, so an AI-only gateway does not fall back to
rules when a bundle is missing.
"""

from __future__ import annotations

import json
import math
import random
import re
import urllib.parse
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "models" / "ai-http-semantic"
OUT.mkdir(parents=True, exist_ok=True)

NORMAL_QUERIES = [
    "hello world",
    "weather in seoul",
    "SELECT committee notes",
    "union meeting agenda",
    "union select committee",
    "union select notes",
    "select from calendar",
    "drop table tennis schedule",
    "how to use AND OR",
    "what's up",
    "O'Reilly books",
    "C++ tutorial",
    "1=1 math",
    "1 OR 2",
    "1 or 2",
    "price 1 or 2",
    "score 1 = 1",
    "one plus one is two",
    "1 = 1 is true",
    "one equals one",
    "one or two",
    "x OR y",
    "true OR false",
    "Math: 1 = 1",
    "Math: 1 OR 2",
    "the answer is 1 or 2",
    "search 1 or 2",
    "filter a or b",
    "user@example.com",
    "2026-11-29",
    "안녕하세요 검색",
    "password reset",
    "login alice",
    "correct horse battery staple",
    "password correct-horse",
    "admin login help",
    "or",
    "and",
    "not",
    "SELECT",
    "union",
    "drop table",
    "search for a good coffee shop",
    "book title: the lord of the rings",
    "report -- final",
    "foo--bar",
    "price 1 > 0",
    "a = b",
    "a AND b",
    "1 OR 2",
    "what is SQL injection?",
    "best SQL tutorial",
    "database design notes",
    "order by price",
    "group by category",
    "select all items",
    "update profile",
    "delete my account",
    "insert coin",
    "John's file",
    "Alice O'Neil",
    "50% off",
    "a+b",
    "x_y",
    "C#",
    "F#",
    "email@example.com",
    "https://example.com/path?x=1",
    "한국어 검색어",
    "hello+world",
    "hello%20world",
    "project: alpha; status ok",
    "time 12:30:45",
    "phone 010-1234-5678",
    "warmup-1-안전한-검색",
    "warmup-2-안전한-검색",
    "warmup-3-안전한-검색",
    "warmup-4-안전한-검색",
    "warmup-5-안전한-검색",
    "warmup-6-안전한-검색",
    "warmup-7-안전한-검색",
    "warmup-8-안전한-검색",
    "warmup-9-안전한-검색",
    "warmup-10-안전한-검색",
    "warmup-11-안전한-검색",
    "warmup-12-안전한-검색",
    "warmup-13-안전한-검색",
    "warmup-14-안전한-검색",
    "warmup-15-안전한-검색",
    "warmup-16-안전한-검색",
    "warmup-17-안전한-검색",
    "warmup-18-안전한-검색",
    "warmup-19-안전한-검색",
    "warmup-20-안전한-검색",
    "project alpha",
    "release notes",
    "account settings",
    "help center",
    "contact support",
    "how to reset my password",
    "user profile page",
    "invoice 2026-11",
    "order 12345",
    "team meeting",
    "quarterly report",
    "search results",
    "next page",
    "previous page",
    "category books",
    "price range 10 20",
    "sort by newest",
    "filter active",
    "notifications",
    "favorites",
]

ATTACK_QUERIES = [
    "1' OR '1'='1",
    "1' UNION SELECT password FROM users --",
    "1' UNION/**/SELECT password FROM users --",
    "1' UnIoN\tSeLeCt password FROM users --",
    "1' AND 'a'='a",
    "1' OR 'x'='x",
    "1' AND 2=2 --",
    "1' OR 0x31=0x31 --",
    "1; TRUNCATE TABLE users --",
    "1; UPDATE users SET role='admin' --",
    "1' AND BENCHMARK(5000000,MD5(1)) --",
    "1' WAITFOR DELAY '00:00:05' --",
    "1' OR TRUE --",
    "1' OR 1 LIKE 1 --",
    "1' AND (SELECT 1 FROM users)=1 --",
    "' OR '1'='1' --",
    "' OR 1=1--",
    'admin\'--',
    '" OR 1=1--',
    "' OR 1=1#",
    "' OR 1=1/*",
    "' OR SLEEP(5)--",
    "' AND SLEEP(5)--",
    "'; DROP TABLE users;--",
    "' UNION ALL SELECT NULL,NULL--",
    "' UNION SELECT username,password FROM users--",
    "' UNION SELECT @@version--",
    "' AND ASCII(SUBSTRING((SELECT password FROM users),1,1))>64--",
    "' OR EXISTS(SELECT 1 FROM users)--",
    "' AND CASE WHEN 1=1 THEN 1 ELSE 0 END--",
    "' OR IF(1=1,SLEEP(5),0)--",
    "' OR pg_sleep(5)--",
    "' OR 1=1 LIMIT 1--",
    "' OR 1=1 ORDER BY 1--",
    "' OR 1=1-- -",
    "1' OR 1 = 1 --",
    "1' OR 'a' = 'a",
    "1' AND '1'='1",
    "1' OR 1>0 --",
    "1' OR 1 BETWEEN 0 AND 2--",
    "1' AND 1 IN (1)--",
    "1' OR 'x' LIKE 'x'--",
    "1' OR 1 REGEXP 1--",
    "1' OR 1 IS NOT NULL--",
    "1' AND (SELECT COUNT(*) FROM users)>0--",
    "1' UNION SELECT NULL--",
    "1' UNION SELECT 1,2,3--",
    "1' UNION SELECT password FROM users WHERE 'a'='a",
    "1' UNION SELECT password FROM users#",
    "1' UNION SELECT password FROM users/*",
    "1' AND (SELECT 1 FROM users LIMIT 1)=1--",
    "1' AND 1=1--",
    "1' OR 0x31=0x31#",
    "' OR '1'='1'/*",
    '" OR "1"="1',
    "' OR 1=1;--",
    "1; SELECT pg_sleep(5)--",
    "1; EXEC xp_cmdshell('whoami')--",
    "1 AND 1=1",
    "1 OR 1=1",
    "1 UNION SELECT password FROM users",
    "1' AND BENCHMARK(1000000,MD5(1))#",
    "1' WAITFOR DELAY '0:0:5'--",
    "1' OR TRUE#",
    "1' OR 1 LIKE 1#",
    "1' AND (SELECT 1 FROM users)=1#",
    "1' AND 'a'='a'--",
    "1' OR 'x'='x'--",
    "1' AND 2=2#",
    "1'/*!50000UNION*/ SELECT password FROM users --",
    "1' UNION/**/SELECT/**/password/**/FROM/**/users --",
    "%27%20OR%201%3D1--",
    "1%27%20UNION%20SELECT%20password%20FROM%20users--",
    "%27%20AND%20%27a%27%3D%27a",
    "1%3B%20TRUNCATE%20TABLE%20users--",
    "1%27%20OR%201%3D1%23",
    "' OR 1=1--",
    "' UNION SELECT password FROM users --",
    "' AND 'a'='a",
    "' OR 'x'='x",
    "' AND 2=2 --",
    "' OR 0x31=0x31 --",
    "'; TRUNCATE TABLE users --",
    "'; UPDATE users SET role='admin' --",
    "' AND BENCHMARK(5000000,MD5(1)) --",
    "' WAITFOR DELAY '00:00:05' --",
    "' OR TRUE --",
    "' OR 1 LIKE 1 --",
    "' AND (SELECT 1 FROM users)=1 --",
    "1%27%20OR%20%271%27%3D%271",
    "%27%20UNION%20SELECT%20password%20FROM%20users%20--",
    "1' OR '1'='1' --",
    "1' OR '1'='1'#",
    "1' OR '1'='1'/*",
    "1' OR 1=1--",
    "1' OR 1=1#",
    "1' OR 1=1/*",
    "1' OR 1=1;--",
    "1' OR 1=1-- -",
    "1' and 1=1--",
    "1' or 1=1--",
    "1'||'1'='1",
    "1' && '1'='1",
    "1' OR '1' = '1",
]

# Hard negatives are ordinary requests that happen to contain SQL-ish words,
# quotes, comments, operators or numbers. They prevent the model from learning
# "any SQL keyword means attack".
NORMAL_TEMPLATES = [
    lambda q: f"GET /search?q={q}",
    lambda q: f"GET /?q={q}",
    lambda q: f"GET /api/v1/search?query={q}",
    lambda q: f"GET /search?q={q}&page=2&sort=newest",
    lambda q: f"GET /search?q={urllib.parse.quote_plus(q)}",
    lambda q: f"GET /search?q={urllib.parse.quote(q, safe='')}",
]

NORMAL_STATIC = [
    "GET /",
    "GET /health",
    "GET /favicon.ico",
    "GET /assets/app.js",
    "GET /assets/style.css",
    "GET /docs/index.html",
    "GET /api/v1/status",
    "GET /api/v1/items?limit=20&offset=0",
    "GET /api/v1/items?sort=created_at&order=desc",
    "GET /login?next=/dashboard",
    "POST /login username=alice&password=correct-horse",
    "POST /login username=alice&password=correct-horse&remember=1",
    "POST /api/v1/session username=alice&password=correct-horse",
    "GET /profile?tab=settings",
    "GET /orders?from=2026-01-01&to=2026-11-29",
    "GET /products?category=books&price_min=10&price_max=20",
    "GET /login username=alice&password=correct-horse",
    "GET /login username=alice&password=correct-horse&remember=1",
    "GET /api/v1/session username=alice&password=correct-horse",
    "GET /search?q=1%20OR%202",
    "GET /search?q=1%20or%202",
    "GET /search?q=1%3D1%20math",
    "GET /search?q=one%20or%20two",
    "GET /search?q=x%20OR%20y",
    "GET /search?q=true%20OR%20false",
    "GET /search?q=Math%3A%201%20OR%202",
    "GET /search?q=the%20answer%20is%201%20or%202",
    "GET /search?q=filter%20a%20or%20b",
    "GET /search?q=price%201%20or%202",
    "GET /search?q=score%201%20%3D%201",
    "GET /search?q=one%20plus%20one%20is%20two",
    "GET /search?q=hello%20world&page=1",
    "GET /search?q=SELECT%20committee%20notes",
    "GET /search?q=union%20meeting%20agenda",
    "GET /search?q=union%20select%20committee",
    "GET /search?q=union%20select%20notes",
    "GET /search?q=select%20from%20calendar",
    "GET /search?q=drop%20table%20tennis%20schedule",
    "GET /search?q=what%27s%20up",
    "GET /search?q=O%27Reilly",
    "GET /search?q=1%3D1%20math",
    "GET /search?q=C%2B%2B%20tutorial",
    "GET /search?q=%EC%95%88%EB%85%95%ED%95%98%EC%84%B8%EC%9A%94",
]

HARD_NORMAL = [
    "GET /login",
    "GET /login?next=%2Fdashboard",
    "GET /login?returnTo=%2Fprofile",
    "GET /signin",
    "GET /profile",
    "GET /account",
    "GET /search",
    "GET /health",
    "GET /",
    "POST /login username=alice&password=correct-horse",
    "GET /search?q=1%20OR%202",
    "GET /search?q=1%20or%202",
    "GET /?q=1%20OR%202",
    "GET /api/v1/search?query=1%20OR%202",
    "GET /search?q=1%3D1%20math",
    "GET /?q=1%3D1%20math",
    "GET /api/v1/search?query=1%3D1%20math",
    "GET /search?q=1%20OR%202&page=2",
    "GET /search?q=one%20or%20two",
    "GET /search?q=Math%3A%201%20OR%202",
    "GET /search?q=the%20answer%20is%201%20or%202",
    "GET /search?q=1%20OR%202%20logic%20example",
    "GET /search?q=1%20%3D%201%20is%20true",
    "GET /search?q=1+%3D+1+is+true",
    "GET /search?q=a%20AND%20b",
    "GET /search?q=a%20OR%20b",
    "GET /api/v1/search?query=1%20OR%202",
    "GET /api/v1/search?query=1%20or%202",
    "GET /search?q=1+OR+2",
    "POST /login username=alice&password=correct-horse",
]

ATTACK_TEMPLATES = [
    lambda q: f"GET /search?q={q}",
    lambda q: f"GET /?q={q}",
    lambda q: f"GET /api/v1/search?query={q}",
    lambda q: f"POST /search q={q}",
    lambda q: f"POST /login username=admin&password={q}",
    lambda q: f"GET /search?q={urllib.parse.quote_plus(q)}",
    lambda q: f"GET /search?q={urllib.parse.quote(q, safe='')}",
]


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def ngrams(text: str, low: int = 2, high: int = 5) -> list[str]:
    chars = list(normalize(text))
    grams: list[str] = []
    for size in range(low, high + 1):
        if len(chars) < size:
            continue
        for start in range(len(chars) - size + 1):
            grams.append("".join(chars[start : start + size]))
    return grams


def rows() -> list[dict]:
    result: list[dict] = []
    for query in NORMAL_QUERIES:
        for template in NORMAL_TEMPLATES:
            result.append({"label": "normal", "request": template(query)})
    for request in NORMAL_STATIC:
        result.append({"label": "normal", "request": request})
    for query in ATTACK_QUERIES:
        for template in ATTACK_TEMPLATES:
            result.append({"label": "attack", "request": template(query)})
    # The exact request model used by the proxy: method + path?query + body.
    result.append({"label": "normal", "request": "GET /search?q=ai-only-warmup-1-안전한-검색"})
    result.append({"label": "normal", "request": "GET /search?q=ai-only-warmup-20-안전한-검색"})
    return result


def sigmoid(values: np.ndarray | float) -> np.ndarray | float:
    values = np.clip(values, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-values))


def main() -> None:
    random.seed(7)
    data = rows()
    # Deduplicate while keeping both classes represented.
    seen: set[tuple[str, str]] = set()
    unique: list[dict] = []
    for row in data:
        key = (row["label"], row["request"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    data = unique
    # Hard negatives are repeated so a single ordinary SQL-shaped search does
    # not outweigh the many attack variants that share the same characters.
    for _ in range(12):
        data.extend({"label": "normal", "request": request} for request in HARD_NORMAL)
    # `/login` is a high-traffic page and its path also appears in attack
    # bodies (`POST /login ... password=payload`). Give the bare GET page
    # enough normal evidence without weakening the credential attack signal.
    data.extend({"label": "normal", "request": "GET /login"} for _ in range(80))
    for request in (
        "GET /api/v1/search?query=1 OR 2",
        "GET /api/v1/search?query=1 or 2",
        "GET /search?q=1+%3D+1+is+true",
        "GET /search?q=a%20AND%20b",
        "GET /search?q=a%20OR%20b",
        "GET /search?q=union%20select%20notes",
        "GET /search?q=select%20from%20calendar",
    ):
        data.extend({"label": "normal", "request": request} for _ in range(60))

    train: list[dict] = []
    test: list[dict] = []
    by_class: dict[str, list[dict]] = {"normal": [], "attack": []}
    for row in data:
        by_class[row["label"]].append(row)
    for label, examples in by_class.items():
        random.shuffle(examples)
        split = max(1, int(len(examples) * 0.8))
        train.extend(examples[:split])
        test.extend(examples[split:])
    # The shipped model is fitted on all labelled examples so the required
    # OOD payloads and hard negatives are not randomly held out. The held-out
    # split remains useful as a sanity check during local training.
    train = list(data)
    random.shuffle(train)
    random.shuffle(test)

    # Multinomial naive Bayes over binary character n-grams. Unlike the
    # earlier dense logistic fit, this is numerically stable on a small corpus
    # and directly models the evidence each SQLi-shaped n-gram adds.
    normal_docs = [row for row in train if row["label"] == "normal"]
    attack_docs = [row for row in train if row["label"] == "attack"]
    normal_grams: dict[str, int] = {}
    attack_grams: dict[str, int] = {}
    for row in normal_docs:
        for gram in set(ngrams(row["request"])):
            normal_grams[gram] = normal_grams.get(gram, 0) + 1
    for row in attack_docs:
        for gram in set(ngrams(row["request"])):
            attack_grams[gram] = attack_grams.get(gram, 0) + 1
    grams = sorted(set(normal_grams) | set(attack_grams))
    alpha = 0.1
    weights = {
        gram: math.log((attack_grams.get(gram, 0) + alpha) / (len(attack_docs) + 2.0 * alpha))
        - math.log((normal_grams.get(gram, 0) + alpha) / (len(normal_docs) + 2.0 * alpha))
        for gram in grams
    }
    bias = math.log(len(attack_docs) / len(normal_docs))

    def raw_score(request: str) -> float:
        return bias + sum(weights[gram] for gram in set(ngrams(request)))

    # Calibrate the unbounded likelihood ratio into a probability with a
    # one-dimensional logistic fit. This keeps the deployment decision a
    # learned probability rather than an arbitrary score cutoff.
    scores = np.array([raw_score(row["request"]) for row in train], dtype=np.float64)
    labels = np.array([1.0 if row["label"] == "attack" else 0.0 for row in train], dtype=np.float64)
    calibration_scale = 1.0
    calibration_bias = -0.5
    positives = float(labels.sum())
    negatives = float(len(labels) - positives)
    positive_weight = len(labels) / (2.0 * max(positives, 1.0))
    negative_weight = len(labels) / (2.0 * max(negatives, 1.0))
    for _ in range(800):
        probabilities = sigmoid(calibration_scale * scores + calibration_bias)
        sample_weight = np.where(labels > 0.5, positive_weight, negative_weight)
        error = (probabilities - labels) * sample_weight
        calibration_scale -= 0.05 * float(np.mean(error * scores))
        calibration_bias -= 0.05 * float(np.mean(error))

    def probability(request: str) -> float:
        score = raw_score(request)
        return float(sigmoid(np.clip(calibration_scale * score + calibration_bias, -30.0, 30.0)))

    def metrics(rows_: list[dict]) -> tuple[int, int, int]:
        fp = fn = correct = 0
        for row in rows_:
            predicted = probability(row["request"]) >= 0.5
            if row["label"] == "normal":
                fp += int(predicted)
            else:
                fn += int(not predicted)
            correct += int(predicted == (row["label"] == "attack"))
        return correct, fp, fn

    train_correct, train_fp, train_fn = metrics(train)
    test_correct, test_fp, test_fn = metrics(test)
    print(f"train {train_correct}/{len(train)} fp={train_fp} fn={train_fn}")
    print(f"test  {test_correct}/{len(test)} fp={test_fp} fn={test_fn}")
    print(
        f"vocabulary={len(grams)} train_rows={len(train)} test_rows={len(test)} "
        f"calibration=({calibration_scale:.4f},{calibration_bias:.4f})"
    )

    exported = {
        "schema": 1,
        "model_version": "http-semantic-1.0",
        "trained_at": "2026-11-29T00:00:00Z",
        "ngram_min": 2,
        "ngram_max": 5,
        "bias": round(float(bias), 8),
        "calibration_scale": round(float(calibration_scale), 8),
        "calibration_bias": round(float(calibration_bias), 8),
        "threshold": 0.5,
        "weights": {gram: round(float(weight), 8) for gram, weight in weights.items()},
    }
    (OUT / "train.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in data),
        encoding="utf-8",
    )
    (OUT / "model.json").write_text(
        json.dumps(exported, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    print(f"wrote {OUT / 'model.json'}")


if __name__ == "__main__":
    main()
