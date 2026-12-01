#!/usr/bin/env python3
"""Send a request corpus through the live Securitai gateway and report recall.

The gateway is the unit under test: an attack is detected only when the
gateway itself answers ``403``.  An upstream 404/405 is not a detection, so
the report does not flatter the engine with origin-server errors.

Usage:
  python3 scripts/eval_proxy.py --corpus /tmp/corpus_full.json \
      --host 127.0.0.1 --port 8787 --split heldout \
      --out /tmp/eval.json
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BLOCK_STATUS = 403


def request_bytes(item: dict) -> bytes:
    target = item.get("path") or "/"
    if not target.startswith("http://") and not target.startswith("https://"):
        if not target.startswith("/"):
            target = "/" + target
    query = item.get("query")
    if query:
        target = f"{target}?{query}"
    headers = dict(item.get("headers") or {})
    headers.setdefault("Host", "127.0.0.1:8080")
    headers.setdefault("Connection", "close")
    body = item.get("body")
    payload = body.encode("utf-8") if isinstance(body, str) else b""
    if payload:
        if item.get("content_type"):
            headers.setdefault("Content-Type", item["content_type"])
        headers["Content-Length"] = str(len(payload))
    method = item.get("method") or "GET"
    lines = [f"{method} {target} HTTP/1.1"]
    for name, value in headers.items():
        cleaned = str(value).replace("\r", " ").replace("\n", " ")
        lines.append(f"{name}: {cleaned}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head.encode("utf-8", "replace") + payload


def probe(item: dict, host: str, port: int, timeout: float) -> dict:
    started = time.perf_counter()
    data = request_bytes(item)
    status = None
    error = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(data)
            response = b""
            while len(response) < 65536:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                response += chunk
                if b"\r\n\r\n" in response:
                    break
        head = response.split(b"\r\n", 1)[0]
        parts = head.split()
        if len(parts) >= 2 and parts[0].startswith(b"HTTP/"):
            status = int(parts[1])
    except Exception as exc:  # noqa: BLE001 - a transport failure is data
        error = f"{type(exc).__name__}: {exc}"
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return {
        "id": item["id"],
        "category": item["category"],
        "label": item["label"],
        "source": item["source"],
        "status": status,
        "error": error,
        "elapsed_ms": elapsed_ms,
    }


def summarize(results: list[dict]) -> dict:
    by_category: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "blocked": 0, "allowed": 0, "errors": 0}
    )
    for result in results:
        bucket = by_category[result["category"]]
        bucket["total"] += 1
        if result["status"] == BLOCK_STATUS:
            bucket["blocked"] += 1
        elif result["error"]:
            bucket["errors"] += 1
        else:
            bucket["allowed"] += 1
    for bucket in by_category.values():
        bucket["recall"] = round(bucket["blocked"] / bucket["total"], 4) if bucket["total"] else 0.0
    attacks = [result for result in results if result["label"] == "attack"]
    normals = [result for result in results if result["label"] == "normal"]
    blocked_attacks = sum(1 for result in attacks if result["status"] == BLOCK_STATUS)
    blocked_normals = sum(1 for result in normals if result["status"] == BLOCK_STATUS)
    errors = sum(1 for result in results if result["error"])
    latencies = [result["elapsed_ms"] for result in results if not result["error"]]
    return {
        "requests": len(results),
        "attacks": len(attacks),
        "normals": len(normals),
        "attacks_blocked": blocked_attacks,
        "recall": round(blocked_attacks / len(attacks), 4) if attacks else 0.0,
        "normals_blocked": blocked_normals,
        "false_positive_rate": round(blocked_normals / len(normals), 4) if normals else 0.0,
        "errors": errors,
        "latency_ms_p50": round(statistics.median(latencies), 2) if latencies else None,
        "latency_ms_p95": (
            round(sorted(latencies)[int(len(latencies) * 0.95)], 2) if latencies else None
        ),
        "by_category": {key: by_category[key] for key in sorted(by_category)},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--split", choices=["all", "heldout", "train"], default="heldout")
    parser.add_argument("--source", choices=["all", "modern", "csic"], default="all")
    parser.add_argument("--category", action="append", default=[])
    parser.add_argument("--limit", type=int)
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--out")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    selected = []
    for item in corpus:
        if args.split != "all" and item.get("split") != args.split:
            continue
        if args.source != "all" and item.get("source") != args.source:
            continue
        if args.category and item.get("category") not in args.category:
            continue
        selected.append(item)
    if args.limit:
        selected = selected[: args.limit]
    if not selected:
        print("no requests selected", file=sys.stderr)
        return 2

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        results = list(
            pool.map(lambda item: probe(item, args.host, args.port, args.timeout), selected)
        )
    elapsed = time.perf_counter() - started
    report = summarize(results)
    report["target"] = f"{args.host}:{args.port}"
    report["split"] = args.split
    report["source"] = args.source
    report["elapsed_seconds"] = round(elapsed, 2)

    if args.out:
        Path(args.out).write_text(
            json.dumps({"report": report, "results": results}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )

    if not args.quiet:
        print(
            f"target {report['target']}  {report['requests']} requests in {elapsed:.1f}s\n"
            f"attacks {report['attacks_blocked']}/{report['attacks']} blocked "
            f"= {report['recall'] * 100:.2f}%   "
            f"normals {report['normals_blocked']}/{report['normals']} blocked "
            f"= {report['false_positive_rate'] * 100:.2f}% FP   errors {report['errors']}\n"
            f"latency p50 {report['latency_ms_p50']} ms  p95 {report['latency_ms_p95']} ms"
        )
        for category, bucket in report["by_category"].items():
            print(
                f"  {category:<22} {bucket['blocked']:>5}/{bucket['total']:<5} "
                f"{bucket['recall'] * 100:6.2f}%  allowed {bucket['allowed']:<5} "
                f"errors {bucket['errors']}"
            )
        misses = [
            result
            for result in results
            if result["label"] == "attack" and result["status"] != BLOCK_STATUS
        ]
        if misses:
            print(f"\nfirst misses ({len(misses)} total):")
            for miss in misses[:25]:
                print(f"  {miss['category']:<18} {miss['id']:<28} status={miss['status']} {miss['error'] or ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
