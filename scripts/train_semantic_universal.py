#!/usr/bin/env python3
"""Train the universal HTTP semantic classifier.

The model is a binary character n-gram naive Bayes classifier over the exact
document the Rust analyzer builds: request line, body and high-signal headers,
plus a repeatedly decoded copy.  Weights are exported as a JSON map and embedded
into the engine, so inference stays offline and dependency-free.

The corpus is split by request id *before* training.  Calibration uses
out-of-fold scores, and the decision threshold is selected on those scores
subject to a false-positive budget.  The held-out split is never used for
weights, calibration or threshold selection.

Usage:
  python3 scripts/train_semantic_universal.py --corpus /tmp/corpus_full.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "models" / "ai-http-semantic"
MODEL_PATH = OUT_DIR / "model.json"
METRICS_PATH = OUT_DIR / "metrics.json"

ALPHA = 0.5
NGRAM_MIN = 2
NGRAM_MAX = 5
MIN_DOCUMENT_FREQUENCY = 2
MAX_VOCABULARY = 40000
MAX_ANALYSIS_CHARS = 16 * 1024
HEADER_NAMES = (
    "user-agent",
    "referer",
    "x-forwarded-for",
    "content-type",
    "x-api-version",
    "x-requested-with",
)


def header(item: dict, name: str) -> str:
    for key, value in (item.get("headers") or {}).items():
        if key.lower() == name:
            return str(value)
    return ""


def decode_percent(text: str) -> str:
    data = text.encode("utf-8", "replace")
    out = bytearray()
    index = 0
    while index < len(data) and len(out) < 8192:
        byte = data[index]
        if (
            byte == ord("%")
            and index + 2 < len(data)
            and chr(data[index + 1]) in "0123456789abcdefABCDEF"
            and chr(data[index + 2]) in "0123456789abcdefABCDEF"
        ):
            out.append(int(data[index + 1 : index + 3], 16))
            index += 3
            continue
        out.append(32 if byte == ord("+") else byte)
        index += 1
    return out.decode("utf-8", "replace")


def decode_unicode(text: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(text):
        if (
            text[index] == "\\"
            and index + 5 < len(text)
            and text[index + 1] == "u"
            and all(char in "0123456789abcdefABCDEF" for char in text[index + 2 : index + 6])
        ):
            code = int(text[index + 2 : index + 6], 16)
            if 0xD800 <= code <= 0xDBFF and text[index + 6 : index + 8] == "\\u":
                low_hex = text[index + 8 : index + 12]
                if len(low_hex) == 4 and all(
                    char in "0123456789abcdefABCDEF" for char in low_hex
                ):
                    low = int(low_hex, 16)
                    if 0xDC00 <= low <= 0xDFFF:
                        out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                        index += 12
                        continue
            out.append(chr(code))
            index += 6
            continue
        out.append(text[index])
        index += 1
    return "".join(out)


def decode_html(text: str) -> str:
    entities = {
        "lt": "<",
        "gt": ">",
        "amp": "&",
        "quot": '"',
        "apos": "'",
        "sol": "/",
        "nbsp": " ",
        "colon": ":",
        "lpar": "(",
        "rpar": ")",
    }
    out: list[str] = []
    index = 0
    while index < len(text):
        if text[index] != "&":
            out.append(text[index])
            index += 1
            continue
        end = text.find(";", index + 1, index + 13)
        if end == -1:
            out.append("&")
            index += 1
            continue
        entity = text[index + 1 : end]
        lowered = entity.lower()
        if lowered in entities:
            out.append(entities[lowered])
            index = end + 1
            continue
        number = None
        if lowered.startswith("#x"):
            try:
                number = int(lowered[2:], 16)
            except ValueError:
                number = None
        elif lowered.startswith("#"):
            try:
                number = int(lowered[1:])
            except ValueError:
                number = None
        if number is not None and 0 < number < 0x110000:
            out.append(chr(number))
            index = end + 1
            continue
        out.append("&")
        index += 1
    return "".join(out)


def decode_layers(text: str) -> str:
    current = text
    for _ in range(3):
        decoded = decode_html(decode_unicode(decode_percent(current)))
        if decoded == current:
            break
        current = decoded
    return current


def analysis_document(item: dict) -> str:
    target = item.get("path") or "/"
    if item.get("query"):
        target += "?" + item["query"]
    raw = f"{item.get('method') or 'GET'} {target}"
    body = item.get("body") or ""
    if body:
        raw += "\n" + body[:8192]
    for name in HEADER_NAMES:
        value = header(item, name)
        if value:
            raw += f"\n{name}: {value[:1024]}"
    decoded = decode_layers(raw)
    document = raw
    if decoded != raw:
        document += "\n[decoded]\n" + decoded
    document = document[:MAX_ANALYSIS_CHARS]
    cookie = header(item, "cookie")
    if cookie:
        document += "\n[cookie] " + cookie[:512]
    return document


def ngrams(text: str) -> list[str]:
    chars = list(" ".join(text.split()).lower())
    grams: list[str] = []
    for size in range(NGRAM_MIN, NGRAM_MAX + 1):
        if size > len(chars):
            break
        for start in range(0, len(chars) - size + 1):
            grams.append("".join(chars[start : start + size]))
    return grams


def counts(documents: list[str]) -> tuple[Counter, int]:
    df: Counter = Counter()
    for document in documents:
        df.update(set(ngrams(document)))
    return df, len(documents)


def train_weights(
    attacks: list[str], normals: list[str], vocabulary: set[str] | None = None
) -> tuple[float, dict[str, float]]:
    df_attack, n_attack = counts(attacks)
    df_normal, n_normal = counts(normals)
    total = Counter(df_attack)
    total.update(df_normal)
    if vocabulary is not None:
        total = Counter({gram: count for gram, count in total.items() if gram in vocabulary})
    bias = math.log((n_attack + ALPHA) / (n_normal + ALPHA))
    weights: dict[str, float] = {}
    for gram, frequency in total.items():
        if frequency < MIN_DOCUMENT_FREQUENCY:
            continue
        p_attack = (df_attack.get(gram, 0) + ALPHA) / (n_attack + 2 * ALPHA)
        p_normal = (df_normal.get(gram, 0) + ALPHA) / (n_normal + 2 * ALPHA)
        weight = math.log(p_attack / p_normal)
        if abs(weight) >= 0.15:
            weights[gram] = weight
    return bias, weights


def score(document: str, bias: float, weights: dict[str, float]) -> float:
    return bias + sum(weights.get(gram, 0.0) for gram in set(ngrams(document)))


def sigmoid(value: np.ndarray | float) -> np.ndarray | float:
    return 1.0 / (1.0 + np.exp(-np.clip(value, -30.0, 30.0)))


def fit_platt(scores: np.ndarray, labels: np.ndarray) -> tuple[float, float]:
    mean = float(scores.mean())
    std = float(scores.std()) or 1.0
    standardised = (scores - mean) / std
    weight = 1.0
    bias = 0.0
    learning_rate = 0.3
    for _ in range(8000):
        probabilities = sigmoid(weight * standardised + bias)
        error = probabilities - labels
        gradient_weight = float(np.mean(error * standardised))
        gradient_bias = float(np.mean(error))
        weight -= learning_rate * gradient_weight
        bias -= learning_rate * gradient_bias
    scale = weight / std
    intercept = bias - weight * mean / std
    return scale, intercept


def metrics(
    probabilities: dict[str, float],
    items: dict[str, dict],
    threshold: float,
    positive_risk: float = 92.0,
) -> dict:
    by_category: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "detected": 0, "allowed": 0}
    )
    attacks = 0
    detected = 0
    normals = 0
    false_positives = 0
    for identifier, probability in probabilities.items():
        item = items[identifier]
        bucket = by_category[item["category"]]
        bucket["total"] += 1
        decision = probability >= threshold
        # The engine maps a positive classification to block-level risk; a
        # negative stays a probability and therefore cannot block on its own.
        if item["label"] == "attack":
            attacks += 1
            if decision:
                detected += 1
                bucket["detected"] += 1
        else:
            normals += 1
            if decision:
                false_positives += 1
                bucket["allowed"] += 1
    for bucket in by_category.values():
        bucket["recall"] = (
            round(bucket["detected"] / bucket["total"], 4) if bucket["total"] else 0.0
        )
    return {
        "threshold": threshold,
        "positive_risk": positive_risk,
        "attacks": attacks,
        "detected": detected,
        "recall": round(detected / attacks, 4) if attacks else 0.0,
        "normals": normals,
        "false_positives": false_positives,
        "false_positive_rate": round(false_positives / normals, 4) if normals else 0.0,
        "by_category": {key: by_category[key] for key in sorted(by_category)},
    }


def choose_threshold(
    probabilities: np.ndarray,
    labels: np.ndarray,
    max_false_positive_rate: float,
    min_threshold: float,
) -> tuple[float, dict]:
    candidates = np.unique(np.round(probabilities, 4))
    candidates = candidates[candidates >= min_threshold]
    if candidates.size == 0:
        candidates = np.array([min_threshold])
    best = None
    fallback = None
    for threshold in candidates:
        predicted = probabilities >= threshold
        true_positive = int(np.sum(predicted & (labels == 1)))
        false_positive = int(np.sum(predicted & (labels == 0)))
        positives = int(np.sum(labels == 1))
        negatives = int(np.sum(labels == 0))
        recall = true_positive / positives if positives else 0.0
        fpr = false_positive / negatives if negatives else 0.0
        entry = {
            "threshold": float(threshold),
            "recall": recall,
            "false_positive_rate": fpr,
        }
        if fpr <= max_false_positive_rate:
            key = (recall, -fpr)
            if best is None or key > best[0]:
                best = (key, entry)
        if fallback is None or recall + (1 - fpr) > fallback[0]:
            fallback = (recall + (1 - fpr), entry)
    chosen = best[1] if best else fallback[1]
    return chosen["threshold"], chosen


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--max-fp", type=float, default=0.01)
    parser.add_argument("--min-threshold", type=float, default=0.65)
    parser.add_argument("--positive-risk", type=float, default=100.0)
    parser.add_argument("--positive-confidence", type=float, default=0.90)
    parser.add_argument("--out", default=str(MODEL_PATH))
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    items = {item["id"]: item for item in corpus}
    train = [item for item in corpus if item["split"] == "train"]
    test = [item for item in corpus if item["split"] == "heldout"]
    train_attacks = [item for item in train if item["label"] == "attack"]
    train_normals = [item for item in train if item["label"] == "normal"]
    test_attacks = [item for item in test if item["label"] == "attack"]
    test_normals = [item for item in test if item["label"] == "normal"]
    print(
        f"train {len(train_attacks)} attack / {len(train_normals)} normal; "
        f"held out {len(test_attacks)} attack / {len(test_normals)} normal"
    )

    documents = {item["id"]: analysis_document(item) for item in corpus}
    attack_documents = [documents[item["id"]] for item in train_attacks]
    normal_documents = [documents[item["id"]] for item in train_normals]

    # Out-of-fold scores give calibration and threshold selection data that the
    # model has not memorised.
    labels = np.array(
        [1] * len(train_attacks) + [0] * len(train_normals), dtype=np.float64
    )
    oof_scores = np.zeros(len(labels))
    folds = 5
    for fold in range(folds):
        fit_attacks = [
            document
            for index, document in enumerate(attack_documents)
            if int(hashlib.sha256(train_attacks[index]["id"].encode()).hexdigest(), 16)
            % folds
            != fold
        ]
        fit_normals = [
            document
            for index, document in enumerate(normal_documents)
            if int(hashlib.sha256(train_normals[index]["id"].encode()).hexdigest(), 16)
            % folds
            != fold
        ]
        bias, weights = train_weights(fit_attacks, fit_normals)
        for index, item in enumerate(train_attacks + train_normals):
            fold_index = (
                int(hashlib.sha256(item["id"].encode()).hexdigest(), 16) % folds
            )
            if fold_index == fold:
                oof_scores[index] = score(documents[item["id"]], bias, weights)

    print("fitting calibration on out-of-fold scores")
    scale, intercept = fit_platt(oof_scores, labels)
    oof_probabilities = 1.0 / (1.0 + np.exp(-(scale * oof_scores + intercept)))
    threshold, chosen = choose_threshold(
        oof_probabilities, labels, args.max_fp, args.min_threshold
    )
    print(
        f"calibration scale={scale:.6f} bias={intercept:.6f}; "
        f"threshold={threshold:.4f} (oof recall={chosen['recall'] * 100:.2f}%, "
        f"fpr={chosen['false_positive_rate'] * 100:.2f}%)"
    )

    print("training final weights on the full training split")
    bias, weights = train_weights(attack_documents, normal_documents)
    # Keep the vocabulary bounded: the most discriminative grams survive.
    if len(weights) > MAX_VOCABULARY:
        weights = dict(
            sorted(weights.items(), key=lambda pair: abs(pair[1]), reverse=True)[
                :MAX_VOCABULARY
            ]
        )

    all_probabilities: dict[str, float] = {}
    for item in corpus:
        raw = score(documents[item["id"]], bias, weights)
        all_probabilities[item["id"]] = float(1.0 / (1.0 + math.exp(-(scale * raw + intercept))))

    oof_report = metrics(
        {item["id"]: float(oof_probabilities[index]) for index, item in enumerate(train_attacks + train_normals)},
        items,
        threshold,
        args.positive_risk,
    )
    test_report = metrics(
        {item["id"]: all_probabilities[item["id"]] for item in test},
        items,
        threshold,
        args.positive_risk,
    )
    full_report = metrics(all_probabilities, items, threshold, args.positive_risk)

    print(
        f"held-out AI-only: {test_report['detected']}/{test_report['attacks']} "
        f"= {test_report['recall'] * 100:.2f}% recall, "
        f"{test_report['false_positive_rate'] * 100:.2f}% FP"
    )
    for category, bucket in test_report["by_category"].items():
        print(
            f"  {category:<20} {bucket['detected']:>5}/{bucket['total']:<5} "
            f"{bucket['recall'] * 100:6.2f}%"
        )

    model = {
        "schema": 1,
        "model_version": "http-semantic-2.1-universal",
        "trained_at": "2026-11-30T00:00:00Z",
        "ngram_min": NGRAM_MIN,
        "ngram_max": NGRAM_MAX,
        "bias": round(bias, 8),
        "calibration_scale": round(scale, 8),
        "calibration_bias": round(intercept, 8),
        "threshold": round(threshold, 6),
        "positive_risk": args.positive_risk,
        "positive_confidence": args.positive_confidence,
        "training": {
            "attacks": len(train_attacks),
            "normals": len(train_normals),
            "csic_included": any(
                item["source"] == "csic" and item["split"] == "train" for item in corpus
            ),
            "vocabulary": len(weights),
        },
        "weights": weights,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(model, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    report = {
        "model_version": model["model_version"],
        "trained_at": model["trained_at"],
        "train_attacks": len(train_attacks),
        "train_normals": len(train_normals),
        "heldout_attacks": len(test_attacks),
        "heldout_normals": len(test_normals),
        "threshold": threshold,
        "calibration": {"scale": scale, "bias": intercept},
        "oof": oof_report,
        "heldout": test_report,
        "full_corpus": full_report,
        "vocabulary": len(weights),
    }
    metrics_path = out.parent / "metrics.json"
    metrics_path.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes), {len(weights)} weights")
    print(f"wrote {metrics_path}")


if __name__ == "__main__":
    main()
