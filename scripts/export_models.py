#!/usr/bin/env python3
"""Export the local sklearn models to a Rust-readable bundle.

The runtime never loads joblib: this script reads the joblib files once and
writes `models/export/` with plain little-endian arrays and JSON metadata that
`securitai-ai` reads directly. It also records reference predictions so the
Rust implementation can be checked for numeric parity.

    .venv-models/bin/python scripts/export_models.py

Read-only with respect to the models: nothing is trained, fitted or re-saved.
"""

import hashlib
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd

MODELS_DIR = "models"
EXPORT_DIR = os.path.join(MODELS_DIR, "export")
STATIC = os.path.join(MODELS_DIR, "static_classifier.joblib")
IFOREST = os.path.join(MODELS_DIR, "network_anomaly_detector.joblib")

COLUMNS = [
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "request_http_method",
    "request_http_request",
    "request_http_protocol",
    "request_user_agent",
    "request_referer",
    "request_host",
    "request_origin",
    "request_cookie",
    "request_content_type",
    "request_accept",
    "request_accept_language",
    "request_accept_encoding",
    "request_do_not_track",
    "request_connection",
    "request_body",
    "response_http_protocol",
    "response_http_status_code",
    "response_http_status_message",
    "response_content_length",
]

TEXT_COLUMNS = [
    "request_http_request",
    "request_user_agent",
    "request_referer",
    "request_host",
    "request_origin",
    "request_cookie",
    "request_content_type",
    "request_accept",
    "request_accept_language",
    "request_accept_encoding",
    "request_connection",
    "request_body",
    "response_http_status_message",
]
NUMERIC_COLUMNS = [
    "src_port",
    "dst_port",
    "request_do_not_track",
    "response_http_status_code",
    "response_content_length",
]
CATEGORICAL_COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "request_http_method",
    "request_http_protocol",
    "response_http_protocol",
]

# Reference rows: benign traffic, three attack families, and rows with missing
# numerics so the imputer and its missing-indicators are exercised.
PARITY_ROWS = [
    {
        "timestamp": "01/Nov/2020:12:23:34 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 55757,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "GET",
        "request_http_request": "/tienda1/publico/anadir.jsp?id=2&nombre=Jam%C3%B3n",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10_10_3; en-US) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/44.0.2403.89 Safari/537.36",
        "request_referer": "http://localhost:8080/tienda1/publico/anadir.jsp",
        "request_host": "localhost:8080",
        "request_connection": "keep-alive",
        "request_accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "request_accept_language": "es-ES,es;q=0.8,en;q=0.6",
        "request_accept_encoding": "gzip, deflate",
        "request_do_not_track": 1,
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 200,
        "response_content_length": 21080,
    },
    {
        "timestamp": "02/Nov/2020:03:11:09 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 49152,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "GET",
        "request_http_request": "/tienda1/publico/buscar.jsp?buscar=%27+OR+%271%27%3D%271",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/45.0.2454.101 Safari/537.36",
        "request_referer": "http://localhost:8080/tienda1/publico/buscar.jsp",
        "request_host": "localhost:8080",
        "request_cookie": "JSESSIONID=8A5F1C3D9E0B7A6C",
        "request_connection": "keep-alive",
        "request_accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "request_accept_encoding": "gzip, deflate",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 200,
        "response_content_length": 512,
    },
    {
        "timestamp": "03/Nov/2020:18:44:02 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 51000,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "GET",
        "request_http_request": "/tienda1/../../../../etc/passwd",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "curl/7.68.0",
        "request_host": "localhost:8080",
        "request_connection": "close",
        "request_accept": "*/*",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 404,
        "response_content_length": 0,
    },
    {
        "timestamp": "04/Nov/2020:09:02:55 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 52000,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "POST",
        "request_http_request": "/tienda1/publico/pagar.jsp",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "sqlmap/1.5.2#stable (http://sqlmap.org)",
        "request_host": "localhost:8080",
        "request_content_type": "application/x-www-form-urlencoded",
        "request_body": "id=1;cat /etc/passwd",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 500,
        "response_content_length": 120,
    },
    {
        # Missing numerics and no text at all: exercises the median imputer and
        # its missing-indicators instead of a well-formed row.
        "request_http_method": "GET",
        "request_http_request": "/",
        "request_http_protocol": "HTTP/1.1",
        "response_http_protocol": "HTTP/1.1",
    },
]

# The pipeline's join step was pickled by reference to a function defined in the
# training script (module __main__), so unpickling needs this name to exist. Its
# token stream is what the Rust port must reproduce: the separator is not a word
# character, so the token list does not depend on the exact delimiter.
class SlidingWindowFeatureExtractor:
    """State-only stand-in for the class defined in the training script."""

    def __setstate__(self, state):
        self.__dict__.update(state)


def _join_text_columns(frame):
    values = np.asarray(frame, dtype=object)
    out = []
    for row in values:
        parts = []
        for value in row:
            if value is None or (isinstance(value, float) and np.isnan(value)):
                parts.append("")
            else:
                parts.append(str(value))
        out.append(" ".join(parts))
    return out


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def blob(name, directory=EXPORT_DIR):
    path = os.path.join(directory, name)
    return {"file": name, "sha256": sha256(path), "bytes": os.path.getsize(path)}


def write_array(name, array, dtype, directory=EXPORT_DIR):
    path = os.path.join(directory, name)
    np.asarray(array, dtype=dtype).tofile(path)
    return blob(name, directory)


def main():
    os.makedirs(EXPORT_DIR, exist_ok=True)

    bundle = joblib.load(STATIC, mmap_mode="r")
    metadata = bundle["metadata"]
    pipeline = bundle["models"]["logistic_regression"]
    preprocessor = pipeline.steps[0][1]
    classifier = pipeline.steps[1][1]

    blocks = {name: (transformer, columns) for name, transformer, columns in preprocessor.transformers_}
    text_pipe = dict(blocks["http_text"][0].steps)
    numeric_pipe = dict(blocks["numeric"][0].steps)
    categorical_pipe = dict(blocks["categorical"][0].steps)

    tfidf = text_pipe["tfidf"]
    numeric_imputer = numeric_pipe["imputer"]
    scaler = numeric_pipe["scale"]
    categorical_imputer = categorical_pipe["imputer"]
    onehot = categorical_pipe["onehot"]

    if list(blocks["http_text"][1]) != TEXT_COLUMNS:
        raise SystemExit("text columns changed; update the Rust mapping too")
    if list(blocks["numeric"][1]) != NUMERIC_COLUMNS:
        raise SystemExit("numeric columns changed; update the Rust mapping too")
    if list(blocks["categorical"][1]) != CATEGORICAL_COLUMNS:
        raise SystemExit("categorical columns changed; update the Rust mapping too")

    # --- TF-IDF -----------------------------------------------------------
    vocabulary = tfidf.vocabulary_
    terms = [None] * len(vocabulary)
    for term, index in vocabulary.items():
        terms[index] = term
    if any(term is None for term in terms):
        raise SystemExit("vocabulary is not contiguous")
    with open(os.path.join(EXPORT_DIR, "vocab.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(terms) + "\n")
    vocab_blob = blob("vocab.txt")
    idf_blob = write_array("idf.f64", np.asarray(tfidf.idf_, dtype="<f8"), "<f8")

    # --- numeric ----------------------------------------------------------
    indicator_columns = []
    if getattr(numeric_imputer, "add_indicator", False) and numeric_imputer.indicator_ is not None:
        indicator_columns = [int(i) for i in numeric_imputer.indicator_.features_]
    numeric = {
        "columns": NUMERIC_COLUMNS,
        "medians": [float(v) for v in numeric_imputer.statistics_],
        "indicator_columns": indicator_columns,
        "scale": [float(v) for v in scaler.scale_],
        # with_mean=False models must not subtract anything, so their centre is
        # zero; a with_mean=True model needs the real mean_ to stay faithful.
        "center": (
            [float(v) for v in scaler.mean_]
            if getattr(scaler, "with_mean", False) and scaler.mean_ is not None
            else [0.0] * len(scaler.scale_)
        ),
        "with_mean": bool(getattr(scaler, "with_mean", False)),
        "n_features": int(scaler.n_features_in_),
    }

    # --- categorical ------------------------------------------------------
    categories = [[str(value) for value in column.tolist()] for column in onehot.categories_]
    with open(os.path.join(EXPORT_DIR, "categories.json"), "w", encoding="utf-8") as handle:
        json.dump({"columns": CATEGORICAL_COLUMNS, "categories": categories}, handle)
    categorical = {
        "columns": CATEGORICAL_COLUMNS,
        "fill": [str(value) for value in categorical_imputer.statistics_],
        "offsets": [int(offset) for offset in np.cumsum([0] + [len(c) for c in categories])[:-1]],
        "n_features": int(sum(len(c) for c in categories)),
        "handle_unknown": str(onehot.handle_unknown),
        "file": blob("categories.json"),
    }

    # --- classifier -------------------------------------------------------
    classes = [int(value) for value in classifier.classes_]
    labels = list(metadata["label_columns"])
    if len(labels) != len(classes):
        raise SystemExit(f"{len(labels)} labels for {len(classes)} classes")
    coef = np.vstack([np.asarray(estimator.coef_, dtype="<f8").reshape(1, -1) for estimator in classifier.estimators_])
    intercept = np.asarray(
        [float(np.asarray(estimator.intercept_).reshape(-1)[0]) for estimator in classifier.estimators_],
        dtype="<f8",
    )
    if coef.shape[1] != classifier.n_features_in_:
        raise SystemExit(f"coef width {coef.shape[1]} != {classifier.n_features_in_}")
    label_type = getattr(getattr(classifier, "label_binarizer_", None), "y_type_", "unknown")
    probability_normalization = "row" if label_type == "multiclass" else "none"
    if coef.shape[0] != len(classes):
        # sklearn collapses a two-class OneVsRest problem into a single binary
        # estimator whose probability pair is [1 - p, p]. The Rust loader scores
        # one sigmoid per class, so such a bundle would be silently wrong.
        raise SystemExit(
            f"{coef.shape[0]} coefficient rows for {len(classes)} classes: "
            "binary OneVsRest output is not supported"
        )
    coef_file = write_array("coef.f64", coef, "<f8")
    intercept_file = write_array("intercept.f64", intercept, "<f8")
    text_features = len(vocabulary)
    numeric_features = numeric["n_features"]
    categorical_features = categorical["n_features"]
    if text_features + numeric_features + categorical_features != coef.shape[1]:
        raise SystemExit("block widths do not add up to the classifier input width")

    # --- isolation forest (documented but not served) ----------------------
    forest = joblib.load(IFOREST, mmap_mode="r")
    detector = forest["detector"]
    iforest = {
        "status": "not_served",
        "reason": (
            "src_ip_code/dst_ip_code/request_host_code are training-time integer "
            "encodings that were not shipped with the model, so the 9-feature "
            "input cannot be reproduced faithfully"
        ),
        "feature_columns": list(forest["network_feature_columns"]),
        "n_estimators": int(detector.n_estimators),
        "max_samples": int(getattr(detector, "max_samples_", 0)),
        "offset": float(getattr(detector, "offset_", 0.0)),
    }

    behavior = joblib.load(os.path.join(MODELS_DIR, "behavior_feature_extractor.joblib"))
    extractor = behavior["feature_extractor"]
    behavior_meta = {
        "status": "not_served",
        "reason": "feature extractor only; no learned parameters and no downstream model",
        "window_size": int(getattr(extractor, "window_size", 0)),
        "step": int(getattr(extractor, "step", 0)),
        "feature_columns": [str(v) for v in getattr(extractor, "feature_columns_", [])],
    }

    # --- parity fixtures --------------------------------------------------
    frame = pd.DataFrame(PARITY_ROWS, columns=COLUMNS)
    probabilities = pipeline.predict_proba(frame)
    predicted_raw = np.asarray(pipeline.predict(frame))
    # OneVsRestClassifier.predict returns a 0/1 indicator matrix (multi-label
    # shape), so the class is the position of the winning column.
    if predicted_raw.ndim == 2:
        predicted = predicted_raw.argmax(axis=1)
    else:
        predicted = predicted_raw.reshape(-1)
    transformed = preprocessor.transform(frame).tocsr()
    first = transformed[0]
    parity = {
        "input_columns": COLUMNS,
        "rows": PARITY_ROWS,
        "probabilities": [[float(v) for v in row] for row in probabilities],
        "predicted": [int(value) for value in predicted],
        "preprocessed_row0": [
            [int(index), float(value)] for index, value in zip(first.indices, first.data)
        ],
        "preprocessed_row0_width": int(transformed.shape[1]),
        "note": "reference output of sklearn 1.9.1 for the exported pipeline",
    }
    with open(os.path.join(EXPORT_DIR, "parity.json"), "w", encoding="utf-8") as handle:
        json.dump(parity, handle)

    manifest = {
        "schema": 1,
        "generated_at": pd.Timestamp.utcnow().isoformat(),
        "sklearn_version": metadata.get("sklearn_version"),
        "model_version": metadata.get("model_version"),
        "trained_at": metadata.get("trained_at"),
        "source": {
            "static_classifier": {"bytes": os.path.getsize(STATIC), "sha256": sha256(STATIC)},
            "network_anomaly_detector": {"bytes": os.path.getsize(IFOREST)},
        },
        "text": {
            "status": "served",
            "columns": TEXT_COLUMNS,
            "ngram_range": [int(v) for v in tfidf.ngram_range],
            "lowercase": bool(tfidf.lowercase),
            "sublinear_tf": bool(tfidf.sublinear_tf),
            "norm": str(tfidf.norm),
            "token_pattern": str(tfidf.token_pattern),
            "terms": text_features,
            "vocab": vocab_blob,
            "idf": idf_blob,
        },
        "numeric": numeric,
        "categorical": categorical,
        "classifier": {
            "status": "served",
            "kind": "one_vs_rest_logistic_regression",
            "classes": classes,
            "labels": labels,
            "n_features": int(coef.shape[1]),
            "coef": coef_file,
            "intercept": intercept_file,
            # sklearn normalises sigmoids only for single-label multiclass
            # targets; the shipped model is multilabel and returns raw ones.
            "label_type": label_type,
            "probability_normalization": probability_normalization,
        },
        "network_anomaly_detector": iforest,
        "behavior_feature_extractor": behavior_meta,
        "scoring": {
            "reliability": 0.65,
            "note": (
                "risk = 100 * (1 - P(normal)); model reliability caps a model-only "
                "score below the block threshold so AI never blocks on its own"
            ),
        },
        "parity": {"file": "parity.json"},
    }
    with open(os.path.join(EXPORT_DIR, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)

    total = sum(
        os.path.getsize(os.path.join(EXPORT_DIR, name)) for name in os.listdir(EXPORT_DIR)
    )
    print(f"exported to {EXPORT_DIR}: {total / 1e6:.1f} MB")
    print(f"  text {text_features} + numeric {numeric_features} + categorical {categorical_features} = {coef.shape[1]}")
    print(f"  classes {classes} ({label_type}, normalisation {probability_normalization}), parity rows {len(PARITY_ROWS)}")
    print(f"  isolation forest: {iforest['status']} ({iforest['reason']})")


if __name__ == "__main__":
    sys.exit(main())
