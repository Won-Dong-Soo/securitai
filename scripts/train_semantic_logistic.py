#!/usr/bin/env python3
"""Train the length-normalised logistic HTTP semantic classifier.

The model represents a request as the set of its character n-grams (2..5) and
L2-normalises the present-gram vector before the dot product.  That matters for
a security model: a long body must not accumulate a verdict just by containing
more characters, and a short benign search must not be judged on length.

Training/validation discipline:

* the corpus is split by request id before anything else,
* the training split is further split into fit and calibration documents,
* weights are fitted on `fit`, early stopping and the decision threshold are
  chosen on `calibration`, and
* the held-out split is never used for weights, stopping, calibration or
  threshold selection.

Usage:
  python3 scripts/train_semantic_logistic.py --corpus /tmp/corpus_full.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "models" / "ai-http-semantic"
MODEL_PATH = OUT_DIR / "model.json"
METRICS_PATH = OUT_DIR / "metrics.json"

NGRAM_MIN = 2
NGRAM_MAX = 5
MIN_DOCUMENT_FREQUENCY = 3
MAX_ANALYSIS_CHARS = 16 * 1024


def is_json_body(body: str) -> bool:
    """True when the body is a complete JSON document."""
    stripped = body.lstrip()
    if not stripped.startswith(("{", "[", '"')):
        return False
    try:
        json.loads(body)
    except (TypeError, ValueError):
        return False
    return True


def json_payload_values(body: str) -> str:
    """Extract only string values from JSON, never keys or punctuation.

    Scoring the serialised object taught the n-gram model compact JSON and
    schema instead of the payload.  Values keep disguised attack text visible
    while field names and credential values stay out of the model.  Mirrors
    `json_payload_values` in the middleware.
    """
    try:
        value = json.loads(body)
    except (TypeError, ValueError):
        return body[:8192]
    values: list[str] = []

    def collect(node) -> None:
        if isinstance(node, str):
            if node:
                values.append(node)
        elif isinstance(node, list):
            for item in node:
                collect(item)
        elif isinstance(node, dict):
            for key, item in node.items():
                if key.lower() in CREDENTIAL_FIELDS:
                    continue
                collect(item)

    collect(value)
    return "\n".join(values)[:8192]


def semantic_document(item: dict) -> str:
    """Mirror of the middleware's `request_semantic` (payload only).

    Method, path and headers stay out: including the endpoint let the model
    learn that particular routes, rather than particular payloads, are attacks.
    Credential submissions and requests without a payload return an empty
    document.  JSON bodies contribute their string values, not their schema.
    """
    if is_auth_submission(item):
        return ""
    body = item.get("body") or ""
    if body:
        payload = json_payload_values(body) if is_json_body(body) else body[:8192]
        if not payload:
            return ""
    elif item.get("query"):
        payload = "?" + item["query"]
    else:
        return ""
    raw = "\n" + payload
    decoded = decode_layers(raw)
    document = raw
    if decoded != raw:
        document += "\n[decoded]\n" + decoded
    decoded_base64 = base64_view(decoded)
    if decoded_base64:
        document += "\n[b64]\n" + decoded_base64
    document = document[:MAX_ANALYSIS_CHARS]
    # Cookies are deliberately excluded.  A session id is a high-entropy
    # identifier, not an attack payload; including it let the n-gram model
    # learn that *any* cookie-bearing short request is an attack.  Explicit
    # cookie payloads (SQLi/XSS/traversal) are covered by the cookie rules.
    return document


AUTH_PATH_WORDS = {
    "auth",
    "authenticate",
    "authentication",
    "authorize",
    "authorization",
    "credential",
    "credentials",
    "login",
    "logout",
    "magiclink",
    "mfa",
    "oauth",
    "oidc",
    "otp",
    "passkey",
    "passphrase",
    "password",
    "saml",
    "session",
    "sessions",
    "signin",
    "signout",
    "sso",
    "token",
    "tokens",
    "totp",
    "webauthn",
}
CREDENTIAL_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "mfa_code",
    "mfacode",
    "otp",
    "otpcode",
    "totp",
    "client_secret",
    "clientsecret",
    "samlresponse",
    "samlrequest",
    "credentialid",
    "authenticatordata",
}


def is_auth_submission(item: dict) -> bool:
    """True when the request is a credential submission.

    The semantic model is trained on attack payloads, not on credential
    variants: it learned that common login JSON (`{"username":..,
    "password":..}`) is an attack, so every SPA login was blocked.  Auth
    submissions are therefore left to the deterministic rules, which still see
    the full request text.  Keep this in sync with the middleware.
    """
    method = (item.get("method") or "GET").upper()
    if method not in {"POST", "PUT", "PATCH"}:
        return False
    path = (item.get("path") or "").lower()
    if any(word in AUTH_PATH_WORDS for word in re.split(r"[^a-z0-9]+", path)):
        return True
    # `_`/`-` inside a segment: /users/sign_in, /magic-link.
    if any(re.sub(r"[^a-z0-9]", "", segment) in AUTH_PATH_WORDS for segment in path.split("/")):
        return True
    body = (item.get("body") or "")[:8192].lower()
    if "grant_type=password" in body or 'grant_type":"password' in body:
        return True
    return any(
        f'"{field}"' in body
        or f"{field}=" in body
        or f"{field}]" in body
        or f"[{field}" in body
        or f'name="{field}"' in body
        for field in CREDENTIAL_FIELDS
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
        entity = text[index + 1 : end].lower()
        if entity in entities:
            out.append(entities[entity])
            index = end + 1
            continue
        number = None
        if entity.startswith("#x"):
            try:
                number = int(entity[2:], 16)
            except ValueError:
                number = None
        elif entity.startswith("#"):
            try:
                number = int(entity[1:])
            except ValueError:
                number = None
        if number is not None and 0 < number < 0x110000:
            out.append(chr(number))
            index = end + 1
            continue
        out.append("&")
        index += 1
    return "".join(out)


def decode_backslash(text: str) -> str:
    mapping = {'"': '"', "/": "/", "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}
    out: list[str] = []
    index = 0
    while index < len(text):
        if text[index] == "\\" and index + 1 < len(text) and text[index + 1] in mapping:
            out.append(mapping[text[index + 1]])
            index += 2
            continue
        out.append(text[index])
        index += 1
    return "".join(out)


def strip_invisible(text: str) -> str:
    hidden = "\u200b\u200c\u200d\ufeff\u00ad\u2060"
    return "".join(character for character in text if character not in hidden)


def fold_fullwidth(text: str) -> str:
    return "".join(
        chr(ord(character) - 0xFEE0) if 0xFF01 <= ord(character) <= 0xFF5E else character
        for character in text
    )


def squash_sql_comments(text: str) -> str:
    out = text.replace("/**/", "")
    while "/*!" in out:
        start = out.find("/*!")
        end = out.find("*/", start)
        if end == -1:
            break
        inner = out[start + 3 : end].lstrip("0123456789")
        out = out[:start] + inner + out[end + 2 :]
    return out


def base64_view(text: str) -> str:
    import base64 as _base64
    import re as _re

    pieces: list[str] = []
    for match in _re.finditer(r"[A-Za-z0-9+/=_-]{16,4096}", text):
        token = match.group(0).rstrip("=")
        if len(token) < 16:
            continue
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        for decoder in (_base64.b64decode, _base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8")
            except Exception:
                continue
            total = len(decoded)
            if total < 6:
                break
            printable = sum(
                1
                for character in decoded
                if character.isascii() and (character.isprintable() or character.isspace())
            )
            if printable * 10 >= total * 9 and "\ufffd" not in decoded:
                pieces.append(decoded.strip())
            break
    return "\n".join(pieces)[:6144]


def decode_layers(text: str) -> str:
    current = text
    for _ in range(3):
        decoded = decode_html(decode_unicode(decode_percent(current)))
        decoded = squash_sql_comments(fold_fullwidth(strip_invisible(decode_backslash(decoded))))
        if decoded == current:
            break
        current = decoded
    return current


def ngrams(text: str) -> list[str]:
    chars = list(" ".join(text.split()).lower())
    grams: list[str] = []
    for size in range(NGRAM_MIN, NGRAM_MAX + 1):
        if size > len(chars):
            break
        for start in range(0, len(chars) - size + 1):
            grams.append("".join(chars[start : start + size]))
    return grams


def fold(item: dict) -> int:
    return int(hashlib.sha256(item["id"].encode()).hexdigest(), 16) % 5


class Dataset:
    def __init__(self, items: list[dict], documents: dict[str, str], vocabulary: dict[str, int]):
        self.items = items
        self.vocabulary = vocabulary
        rows: list[int] = []
        columns: list[int] = []
        counts: list[int] = []
        labels: list[float] = []
        for row, item in enumerate(items):
            grams = set(ngrams(documents[item["id"]]))
            ids = [vocabulary[gram] for gram in grams if gram in vocabulary]
            rows.extend([row] * len(ids))
            columns.extend(ids)
            counts.append(max(1, len(ids)))
            labels.append(1.0 if item["label"] == "attack" else 0.0)
        self.rows = np.asarray(rows, dtype=np.int64)
        self.columns = np.asarray(columns, dtype=np.int64)
        self.counts = np.asarray(counts, dtype=np.float64)
        self.labels = np.asarray(labels, dtype=np.float64)


def fit_weights(
    dataset: Dataset,
    vocabulary_size: int,
    learning_rate: float,
    regularisation: float,
    epochs: int,
    evaluation: Dataset | None = None,
) -> tuple[np.ndarray, float, int]:
    weights = np.zeros(vocabulary_size)
    bias = 0.0
    positives = float(dataset.labels.sum())
    negatives = float(len(dataset.labels) - positives)
    class_weight = np.where(
        dataset.labels == 1.0,
        len(dataset.labels) / (2.0 * positives),
        len(dataset.labels) / (2.0 * negatives),
    )
    best_weights = weights.copy()
    best_bias = bias
    best_loss = float("inf")
    best_epoch = 0
    for epoch in range(1, epochs + 1):
        score = bias + np.bincount(
            dataset.rows,
            weights=weights[dataset.columns],
            minlength=len(dataset.labels),
        ) / np.sqrt(dataset.counts)
        probability = 1.0 / (1.0 + np.exp(-np.clip(score, -30.0, 30.0)))
        gradient = (probability - dataset.labels) * class_weight
        weight_gradient = np.bincount(
            dataset.columns,
            weights=(gradient / np.sqrt(dataset.counts))[dataset.rows],
            minlength=vocabulary_size,
        ) + regularisation * weights
        weights -= learning_rate * weight_gradient
        bias -= learning_rate * float(gradient.mean())

        if evaluation is not None and epoch % 10 == 0:
            eval_score = bias + np.bincount(
                evaluation.rows,
                weights=weights[evaluation.columns],
                minlength=len(evaluation.labels),
            ) / np.sqrt(evaluation.counts)
            eval_probability = 1.0 / (1.0 + np.exp(-np.clip(eval_score, -30.0, 30.0)))
            loss = -float(
                np.mean(
                    evaluation.labels * np.log(eval_probability + 1e-9)
                    + (1.0 - evaluation.labels) * np.log(1.0 - eval_probability + 1e-9)
                )
            )
            if loss < best_loss:
                best_loss = loss
                best_weights = weights.copy()
                best_bias = bias
                best_epoch = epoch
    if evaluation is not None:
        return best_weights, best_bias, best_epoch
    return weights, bias, epochs


def probabilities(dataset: Dataset, weights: np.ndarray, bias: float) -> np.ndarray:
    score = bias + np.bincount(
        dataset.rows,
        weights=weights[dataset.columns],
        minlength=len(dataset.labels),
    ) / np.sqrt(dataset.counts)
    return 1.0 / (1.0 + np.exp(-np.clip(score, -30.0, 30.0)))


def report(
    items: list[dict], probability: np.ndarray, threshold: float
) -> dict:
    categories: dict[str, dict] = {}
    detected = attacks = normals = false_positives = 0
    modern_false_positives = 0
    for index, item in enumerate(items):
        bucket = categories.setdefault(
            item["category"], {"total": 0, "detected": 0, "false_positives": 0}
        )
        bucket["total"] += 1
        positive = bool(probability[index] >= threshold)
        if item["label"] == "attack":
            attacks += 1
            if positive:
                detected += 1
                bucket["detected"] += 1
        else:
            normals += 1
            if positive:
                false_positives += 1
                bucket["false_positives"] += 1
                if item["source"] == "modern":
                    modern_false_positives += 1
    for bucket in categories.values():
        bucket["recall"] = (
            round(bucket["detected"] / bucket["total"], 4) if bucket["total"] else 0.0
        )
    return {
        "threshold": threshold,
        "attacks": attacks,
        "detected": detected,
        "recall": round(detected / attacks, 4) if attacks else 0.0,
        "normals": normals,
        "false_positives": false_positives,
        "false_positive_rate": round(false_positives / normals, 4) if normals else 0.0,
        "modern_false_positives": modern_false_positives,
        "by_category": {key: categories[key] for key in sorted(categories)},
    }


def choose_threshold(
    probability: np.ndarray,
    labels: np.ndarray,
    max_false_positive_rate: float,
    minimum: float,
) -> tuple[float, dict]:
    best = None
    for threshold in np.unique(np.round(probability, 4)):
        if threshold < minimum:
            continue
        predicted = probability >= threshold
        true_positive = int(np.sum(predicted & (labels == 1)))
        false_positive = int(np.sum(predicted & (labels == 0)))
        positives = int(np.sum(labels == 1))
        negatives = int(np.sum(labels == 0))
        recall = true_positive / positives if positives else 0.0
        fpr = false_positive / negatives if negatives else 0.0
        if fpr <= max_false_positive_rate and (
            best is None or (recall, -fpr) > (best["recall"], -best["false_positive_rate"])
        ):
            best = {"threshold": float(threshold), "recall": recall, "false_positive_rate": fpr}
    if best is None:
        best = {"threshold": minimum, "recall": 0.0, "false_positive_rate": 0.0}
    return best["threshold"], best


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--max-fp", type=float, default=0.005)
    parser.add_argument("--learning-rate", type=float, default=0.2)
    parser.add_argument("--regularisation", type=float, default=1e-5)
    parser.add_argument("--epochs", type=int, default=500)
    parser.add_argument("--min-threshold", type=float, default=0.5)
    parser.add_argument("--positive-risk", type=float, default=100.0)
    parser.add_argument("--positive-confidence", type=float, default=0.90)
    parser.add_argument("--out", default=str(MODEL_PATH))
    args = parser.parse_args()

    corpus = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
    documents = {item["id"]: semantic_document(item) for item in corpus}
    # Train only on documents the runtime analyser will actually score.  Auth
    # submissions and path-only requests abstain, so including them here would
    # calibrate on traffic the model never sees.
    scorable = [item for item in corpus if documents[item["id"]]]
    print(f"scorable {len(scorable)} of {len(corpus)} corpus documents")
    corpus = scorable
    train = [item for item in corpus if item["split"] == "train"]
    heldout = [item for item in corpus if item["split"] == "heldout"]
    fit = [item for item in train if fold(item) != 0]
    calibration = [item for item in train if fold(item) == 0]
    print(
        f"train {len(train)} (fit {len(fit)}, calibration {len(calibration)}), "
        f"held out {len(heldout)}"
    )

    vocabulary_counts: Counter = Counter()
    for item in fit:
        vocabulary_counts.update(set(ngrams(documents[item["id"]])))
    keys = [gram for gram, count in sorted(vocabulary_counts.items()) if count >= MIN_DOCUMENT_FREQUENCY]
    vocabulary = {gram: index for index, gram in enumerate(keys)}
    print(f"vocabulary {len(vocabulary)} n-grams (min df {MIN_DOCUMENT_FREQUENCY})")

    fit_dataset = Dataset(fit, documents, vocabulary)
    calibration_dataset = Dataset(calibration, documents, vocabulary)
    heldout_dataset = Dataset(heldout, documents, vocabulary)

    weights, bias, best_epoch = fit_weights(
        fit_dataset,
        len(vocabulary),
        args.learning_rate,
        args.regularisation,
        args.epochs,
        calibration_dataset,
    )
    calibration_probability = probabilities(calibration_dataset, weights, bias)
    threshold, chosen = choose_threshold(
        calibration_probability,
        calibration_dataset.labels,
        args.max_fp,
        args.min_threshold,
    )
    print(
        f"early stop at epoch {best_epoch}; threshold {threshold:.4f} "
        f"(calibration recall {chosen['recall'] * 100:.2f}%, "
        f"fpr {chosen['false_positive_rate'] * 100:.2f}%)"
    )

    heldout_probability = probabilities(heldout_dataset, weights, bias)
    heldout_report = report(heldout, heldout_probability, threshold)
    print(
        f"held-out: {heldout_report['detected']}/{heldout_report['attacks']} "
        f"= {heldout_report['recall'] * 100:.2f}% recall, "
        f"{heldout_report['false_positive_rate'] * 100:.2f}% FP "
        f"({heldout_report['modern_false_positives']} modern normals)"
    )
    for category, bucket in heldout_report["by_category"].items():
        print(
            f"  {category:<20} {bucket['detected']:>5}/{bucket['total']:<5} "
            f"{bucket['recall'] * 100:6.2f}%"
        )

    # Keep only weights that can move a score; the rest are numerical dust.
    exported = {
        gram: round(float(weights[index]), 8)
        for gram, index in vocabulary.items()
        if abs(float(weights[index])) >= 1e-4
    }
    model = {
        "schema": 3,
        "model_version": "http-logistic-3.0",
        "trained_at": "2026-11-30T00:00:00Z",
        "kind": "logistic-l2",
        "ngram_min": NGRAM_MIN,
        "ngram_max": NGRAM_MAX,
        "bias": round(float(bias), 8),
        "threshold": round(threshold, 6),
        "positive_risk": args.positive_risk,
        "positive_confidence": args.positive_confidence,
        "training": {
            "fit": len(fit),
            "calibration": len(calibration),
            "heldout": len(heldout),
            "vocabulary": len(exported),
            "epochs": best_epoch,
        },
        "weights": exported,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(model, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    metrics = {
        "model_version": model["model_version"],
        "trained_at": model["trained_at"],
        "threshold": threshold,
        "calibration": chosen,
        "heldout": heldout_report,
        "vocabulary": len(exported),
        "epochs": best_epoch,
    }
    METRICS_PATH.write_text(json.dumps(metrics, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes), {len(exported)} weights")
    print(f"wrote {METRICS_PATH}")


if __name__ == "__main__":
    main()
