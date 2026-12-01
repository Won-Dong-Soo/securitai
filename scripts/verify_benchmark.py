#!/usr/bin/env python3
"""Prove that the benchmark corpus does not reuse training/evaluation data.

Two independent checks against every regenerated generator output:

1. exact request fingerprints (method, path, query, body) must not intersect;
2. payload literals (query values, JSON/form string values, multipart parts,
   header values) of length >= 16 must not appear verbatim in any reference
   request.

The reference side is over-inclusive: it contains train *and* held-out items
from every generator used in this project, so the check is stricter than
"training data only".

Usage:
  python3 scripts/verify_benchmark.py --bench /tmp/bench_corpus.json \
      --reference /tmp/ref_broad.json --reference /tmp/ref_disguised.json \
      --reference /tmp/ref_attack.json --out /tmp/bench_verify.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

MIN_LITERAL = 16


def canonical(item: dict) -> str:
    raw = "\x1f".join(
        [
            (item.get("method") or "GET").upper(),
            item.get("path") or "/",
            item.get("query") or "",
            item.get("body") or "",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def full_fingerprint(item: dict) -> str:
    """Exact request including headers, for duplicate detection inside the bench."""
    headers = "\x1e".join(
        f"{name.lower()}:{value}" for name, value in sorted((item.get("headers") or {}).items())
    )
    return hashlib.sha256((canonical(item) + "\x1d" + headers).encode("utf-8", "replace")).hexdigest()


def header_value(item: dict, name: str) -> str:
    for key, value in (item.get("headers") or {}).items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def payload_values(item: dict) -> set[str]:
    """String literals a request actually carries, excluding boring metadata."""
    values: set[str] = set()
    query = item.get("query")
    if query:
        for _, value in parse_query(query):
            if len(value) >= MIN_LITERAL:
                values.add(value)
    body = item.get("body") or ""
    ctype = (item.get("content_type") or "").lower()
    if body:
        if "json" in ctype or body.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except Exception:  # noqa: BLE001 - malformed JSON is still a payload
                parsed = None
            if parsed is not None:
                values.update(walk_strings(parsed))
        if "x-www-form-urlencoded" in ctype or re.fullmatch(r"[\w%.+-]+=[^&]*(&[\w%.+-]+=[^&]*)*", body):
            for _, value in parse_query(body):
                if len(value) >= MIN_LITERAL:
                    values.add(value)
        if "multipart/form-data" in ctype:
            for part in re.findall(r"\r?\n\r?\n([^\r\n]+)", body):
                if len(part) >= MIN_LITERAL:
                    values.add(part)
            for filename in re.findall(r'filename="([^"]+)"', body):
                if len(filename) >= MIN_LITERAL:
                    values.add(filename)
        if len(body) >= MIN_LITERAL and "multipart/form-data" not in ctype:
            stripped = body.strip()
            if len(stripped) >= MIN_LITERAL:
                values.add(stripped)
    for name in ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
                 "X-Api-Version", "Authorization", "Cookie", "Origin", "X-Original-URL"):
        value = header_value(item, name)
        if len(value) >= MIN_LITERAL and name not in ("User-Agent", "Origin"):
            values.add(value)
    return {value for value in values if len(value) >= MIN_LITERAL}


def walk_strings(node) -> set[str]:
    found: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if len(current) >= MIN_LITERAL:
                found.add(current)
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return found


def parse_query(query: str) -> list[tuple[str, str]]:
    from urllib.parse import unquote_plus

    pairs = []
    for chunk in query.split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        pairs.append((unquote_plus(name), unquote_plus(value)))
    return pairs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", required=True)
    parser.add_argument("--reference", action="append", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()

    bench = json.loads(Path(args.bench).read_text(encoding="utf-8"))
    references = []
    for path in args.reference:
        references.extend(json.loads(Path(path).read_text(encoding="utf-8")))

    ref_fingerprints = {canonical(item) for item in references}
    ref_literals: set[str] = set()
    for item in references:
        ref_literals.update(payload_values(item))

    bench_fingerprints: dict[str, str] = {}
    internal_duplicates = 0
    fingerprint_hits = []
    literal_hits = []
    for item in bench:
        fingerprint = canonical(item)
        full = full_fingerprint(item)
        if full in bench_fingerprints:
            internal_duplicates += 1
        bench_fingerprints[full] = item["id"]
        if fingerprint in ref_fingerprints:
            fingerprint_hits.append(item["id"])
        for value in payload_values(item):
            if value in ref_literals:
                literal_hits.append({"id": item["id"], "value": value[:160]})

    by_category: dict[str, dict[str, int]] = {}
    for item in bench:
        bucket = by_category.setdefault(item["category"], {"normal": 0, "attack": 0})
        bucket[item["label"]] = bucket.get(item["label"], 0) + 1

    report = {
        "bench_requests": len(bench),
        "bench_ids": len({item["id"] for item in bench}),
        "reference_requests": len(references),
        "bench_normal": sum(1 for item in bench if item["label"] == "normal"),
        "bench_attack": sum(1 for item in bench if item["label"] == "attack"),
        "exact_fingerprint_hits": len(fingerprint_hits),
        "exact_fingerprint_examples": fingerprint_hits[:10],
        "internal_duplicate_fingerprints": internal_duplicates,
        "payload_literal_hits": len(literal_hits),
        "payload_literal_examples": literal_hits[:10],
        "by_category": by_category,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"bench {len(bench)} requests ({report['bench_normal']} normal / {report['bench_attack']} attack)")
    print(f"references {len(references)} requests from {len(args.reference)} corpora")
    print(f"exact request duplicates in references: {len(fingerprint_hits)}")
    print(f"payload literals found in references:   {len(literal_hits)}")
    print(f"duplicate fingerprints inside bench:    {internal_duplicates}")
    if fingerprint_hits or literal_hits:
        print("FAIL: benchmark is not independent", file=sys.stderr)
        for hit in literal_hits[:10]:
            print(f"  {hit['id']}: {hit['value']!r}", file=sys.stderr)
        return 1
    if internal_duplicates:
        print(f"WARN: {internal_duplicates} byte-identical requests inside the bench", file=sys.stderr)
    print("PASS: no benchmark request or payload literal comes from the reference corpora")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
