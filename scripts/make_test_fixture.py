#!/usr/bin/env python3
"""Build the small, committed model bundle used by `engine/ai`'s parity test.

The production bundle comes from a 4.4 GB joblib and is git-ignored, so the
parity test would have nothing to check on a clean checkout. This script fits a
miniature pipeline with exactly the same structure (TF-IDF + median/indicator +
most-frequent/one-hot + one-vs-rest logistic regression) on synthetic rows and
exports it with the same schema, so real sklearn output is replayed on every
test run.

    .venv-models/bin/python scripts/make_test_fixture.py

The output (`engine/ai/tests/fixtures/http-bundle`, a few KB) is committed. The
production model is never modified by this script.
"""

import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from export_models import (  # noqa: E402
    CATEGORICAL_COLUMNS,
    COLUMNS,
    NUMERIC_COLUMNS,
    TEXT_COLUMNS,
    _join_text_columns,
    blob,
    write_array,
)

OUT_DIR = os.path.join("engine", "ai", "tests", "fixtures", "http-bundle")
LABELS = ["000 - Normal", "066 - SQL Injection", "126 - Path Traversal"]
MODEL_VERSION = "fixture-tiny-1.0"

TRAINING_ROWS = [
    # benign
    {"src_port": 50001, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/anadir.jsp?id=2", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (Macintosh) Chrome/44.0", "request_host": "localhost:8080",
     "request_accept": "text/html", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 200, "response_content_length": 2100},
    {"src_port": 50002, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/carrito.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (Windows NT 6.1) Chrome/45.0", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 200,
     "response_content_length": 1500},
    {"src_port": 50003, "dst_port": 80, "request_http_method": "POST",
     "request_http_request": "/tienda1/publico/pagar.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (X11; Linux) Firefox/78.0", "request_host": "localhost:8080",
     "request_body": "nombre=Juan&cantidad=2", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 200, "response_content_length": 900},
    {"src_port": 50004, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/perfil.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "curl/7.68.0", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 200,
     "response_content_length": 1200},
    {"src_port": 50005, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/entrar.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (Macintosh) Safari/537.36", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 200,
     "response_content_length": 800},
    {"src_port": 50006, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/imagenes/logo.png", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/46.0", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 304},
    {"src_port": 50007, "dst_port": 80, "request_http_method": "POST",
     "request_http_request": "/tienda1/publico/comentar.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (X11; Linux) Chrome/44.0", "request_host": "localhost:8080",
     "request_body": "comentario=buen+producto", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 200, "response_content_length": 1100},
    {"src_port": 50008, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/anadir.jsp?id=7", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "Mozilla/5.0 (Macintosh) Chrome/44.0", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 200,
     "response_content_length": 2200},
    # injection
    {"src_port": 51001, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/buscar.jsp?buscar=' OR '1'='1", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "sqlmap/1.5.2#stable", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 500,
     "response_content_length": 300},
    {"src_port": 51002, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/buscar.jsp?id=1 union select password from users",
     "request_http_protocol": "HTTP/1.1", "request_user_agent": "sqlmap/1.5.2#stable",
     "request_host": "localhost:8080", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 500, "response_content_length": 420},
    {"src_port": 51003, "dst_port": 80, "request_http_method": "POST",
     "request_http_request": "/tienda1/publico/pagar.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "sqlmap/1.5.2#stable", "request_host": "localhost:8080",
     "request_body": "id=1;cat /etc/passwd", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 500, "response_content_length": 120},
    {"src_port": 51004, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/../../../../etc/passwd", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "curl/7.68.0", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 404},
    {"src_port": 51005, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/buscar.jsp?buscar=1 union select null,null",
     "request_http_protocol": "HTTP/1.1", "request_user_agent": "sqlmap/1.5.2#stable",
     "request_host": "localhost:8080", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 500, "response_content_length": 380},
    {"src_port": 51006, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/buscar.jsp?buscar=' or 1=1 --", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "sqlmap/1.5.2#stable", "request_host": "localhost:8080",
     "response_http_protocol": "HTTP/1.1", "response_http_status_code": 500,
     "response_content_length": 350},
    {"src_port": 51007, "dst_port": 80, "request_http_method": "POST",
     "request_http_request": "/tienda1/publico/entrar.jsp", "request_http_protocol": "HTTP/1.1",
     "request_user_agent": "sqlmap/1.5.2#stable", "request_host": "localhost:8080",
     "request_body": "usuario=admin'+or+'1'='1", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 500, "response_content_length": 260},
    {"src_port": 51008, "dst_port": 80, "request_http_method": "GET",
     "request_http_request": "/tienda1/publico/descargar.jsp?file=../../../../etc/passwd",
     "request_http_protocol": "HTTP/1.1", "request_user_agent": "curl/7.68.0",
     "request_host": "localhost:8080", "response_http_protocol": "HTTP/1.1",
     "response_http_status_code": 404, "response_content_length": 400},
]

# One benign row, one injection row, one row with missing numerics, one with an
# unknown category (PUT), so imputation, indicators and handle_unknown are all
# exercised by the reference.
PARITY_ROWS = [
    {
        "timestamp": "01/Nov/2020:12:23:34 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 55757,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "GET",
        "request_http_request": "/tienda1/publico/anadir.jsp?id=2",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "Mozilla/5.0 (Macintosh) Chrome/44.0",
        "request_host": "localhost:8080",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 200,
        "response_content_length": 2100,
    },
    {
        "timestamp": "02/Nov/2020:03:11:09 +0100",
        "src_ip": "172.26.0.1",
        "src_port": 49152,
        "dst_ip": "172.26.0.4",
        "dst_port": 80,
        "request_http_method": "GET",
        "request_http_request": "/tienda1/publico/buscar.jsp?buscar=' OR '1'='1",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "sqlmap/1.5.2#stable",
        "request_host": "localhost:8080",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 500,
        "response_content_length": 300,
    },
    {
        "request_http_method": "GET",
        "request_http_request": "/tienda1/publico/carrito.jsp",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "Mozilla/5.0 (Windows NT 6.1) Chrome/45.0",
        "request_host": "localhost:8080",
        "response_http_protocol": "HTTP/1.1",
    },
    {
        "src_port": 50009,
        "dst_port": 8080,
        "request_http_method": "PUT",
        "request_http_request": "/tienda1/publico/buscar.jsp?buscar=1 union select password",
        "request_http_protocol": "HTTP/1.1",
        "request_user_agent": "sqlmap/1.5.2#stable",
        "request_host": "other.test",
        "response_http_protocol": "HTTP/1.1",
        "response_http_status_code": 501,
        "response_content_length": 90,
    },
]


def json_rows(rows):
    """Replaces NaN/NaT with null so the JSON stays valid."""
    cleaned = []
    for row in rows:
        item = {}
        for column in COLUMNS:
            value = row.get(column)
            if value is None or (isinstance(value, float) and np.isnan(value)):
                continue
            if value is pd.NaT:
                continue
            item[column] = value
        cleaned.append(item)
    return cleaned


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    # Keep the fields that are not the signal identical across classes. With
    # varying ports or timestamps the classifier learns a threshold on those
    # instead of the HTTP text, which makes the fixture meaningless.
    for row in TRAINING_ROWS:
        row["timestamp"] = "01/Nov/2020:12:23:34 +0100"
        row["src_ip"] = "172.26.0.1"
        row["dst_ip"] = "172.26.0.4"
        row["request_do_not_track"] = 1
        row["src_port"] = 50000
        row["dst_port"] = 80
    # Leave one numeric cell empty per class so the median imputer creates
    # indicators without the indicator itself becoming the label.
    TRAINING_ROWS[3].pop("response_http_status_code", None)
    TRAINING_ROWS[11].pop("response_content_length", None)
    frame = pd.DataFrame(TRAINING_ROWS, columns=COLUMNS)
    # Three classes, because `OneVsRestClassifier` collapses a two-class problem
    # into a single binary estimator while the loader expects one coefficient
    # row per class (as the production model has).
    labels = np.array([0] * 8 + [1, 1, 2, 2, 1, 1, 1, 2])

    text_pipe = Pipeline([
        ("join", FunctionTransformer(_join_text_columns)),
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
    ])
    numeric_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
        ("scale", StandardScaler(with_mean=False)),
    ])
    categorical_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore")),
    ])
    preprocessor = ColumnTransformer([
        ("http_text", text_pipe, TEXT_COLUMNS),
        ("numeric", numeric_pipe, NUMERIC_COLUMNS),
        ("categorical", categorical_pipe, CATEGORICAL_COLUMNS),
    ])
    pipeline = Pipeline([
        ("preprocessor", preprocessor),
        ("classifier", OneVsRestClassifier(LogisticRegression(max_iter=5000))),
    ])
    pipeline.fit(frame, labels)

    # Read the *fitted* blocks from the ColumnTransformer, not the unfitted
    # top-level pipelines.
    blocks = {name: (transformer, columns) for name, transformer, columns in preprocessor.transformers_}
    tfidf = dict(blocks["http_text"][0].steps)["tfidf"]
    numeric_imputer = dict(blocks["numeric"][0].steps)["imputer"]
    scaler = dict(blocks["numeric"][0].steps)["scale"]
    categorical_imputer = dict(blocks["categorical"][0].steps)["imputer"]
    onehot = dict(blocks["categorical"][0].steps)["onehot"]
    classifier = pipeline.steps[-1][1]

    vocabulary = tfidf.vocabulary_
    terms = [None] * len(vocabulary)
    for term, index in vocabulary.items():
        terms[index] = term
    with open(os.path.join(OUT_DIR, "vocab.txt"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(terms) + "\n")
    vocab_blob = blob("vocab.txt", OUT_DIR)
    idf_blob = write_array("idf.f64", np.asarray(tfidf.idf_, dtype="<f8"), "<f8", OUT_DIR)

    indicator_columns = []
    if getattr(numeric_imputer, "add_indicator", False) and numeric_imputer.indicator_ is not None:
        indicator_columns = [int(i) for i in numeric_imputer.indicator_.features_]
    numeric = {
        "columns": NUMERIC_COLUMNS,
        "medians": [float(v) for v in numeric_imputer.statistics_],
        "indicator_columns": indicator_columns,
        "scale": [float(v) for v in scaler.scale_],
        "center": (
            [float(v) for v in scaler.mean_]
            if getattr(scaler, "with_mean", False) and scaler.mean_ is not None
            else [0.0] * len(scaler.scale_)
        ),
        "with_mean": bool(getattr(scaler, "with_mean", False)),
        "n_features": int(scaler.n_features_in_),
    }

    categories = [[str(value) for value in column.tolist()] for column in onehot.categories_]
    with open(os.path.join(OUT_DIR, "categories.json"), "w", encoding="utf-8") as handle:
        json.dump({"columns": CATEGORICAL_COLUMNS, "categories": categories}, handle)
    categorical = {
        "columns": CATEGORICAL_COLUMNS,
        "fill": [str(value) for value in categorical_imputer.statistics_],
        "offsets": [int(offset) for offset in np.cumsum([0] + [len(c) for c in categories])[:-1]],
        "n_features": int(sum(len(c) for c in categories)),
        "handle_unknown": str(onehot.handle_unknown),
        "file": blob("categories.json", OUT_DIR),
    }

    coef = np.vstack([
        np.asarray(estimator.coef_, dtype="<f8").reshape(1, -1)
        for estimator in classifier.estimators_
    ])
    intercept = np.asarray(
        [float(np.asarray(estimator.intercept_).reshape(-1)[0]) for estimator in classifier.estimators_],
        dtype="<f8",
    )
    label_type = getattr(getattr(classifier, "label_binarizer_", None), "y_type_", "unknown")
    probability_normalization = "row" if label_type == "multiclass" else "none"
    if coef.shape[0] != len(classifier.classes_):
        raise SystemExit(
            f"{coef.shape[0]} coefficient rows for {len(classifier.classes_)} classes; "
            "a binary model is not representable by the loader"
        )
    coef_blob = write_array("coef.f64", coef, "<f8", OUT_DIR)
    intercept_blob = write_array("intercept.f64", intercept, "<f8", OUT_DIR)

    parity_frame = pd.DataFrame(json_rows(PARITY_ROWS), columns=COLUMNS)
    probabilities = pipeline.predict_proba(parity_frame)
    predicted_raw = np.asarray(pipeline.predict(parity_frame))
    predicted = (
        predicted_raw.argmax(axis=1) if predicted_raw.ndim == 2 else predicted_raw.reshape(-1)
    )
    transformed = preprocessor.transform(parity_frame).tocsr()
    first = transformed[0]
    with open(os.path.join(OUT_DIR, "parity.json"), "w", encoding="utf-8") as handle:
        json.dump({
            "input_columns": COLUMNS,
            "rows": json_rows(PARITY_ROWS),
            "probabilities": [[float(v) for v in row] for row in probabilities],
            "predicted": [int(v) for v in predicted],
            "preprocessed_row0": [
                [int(index), float(value)] for index, value in zip(first.indices, first.data)
            ],
            "preprocessed_row0_width": int(transformed.shape[1]),
            "note": "reference output for the committed tiny fixture (sklearn)",
        }, handle)

    manifest = {
        "schema": 1,
        "generated_at": "2026-11-20T00:00:00+00:00",
        "sklearn_version": __import__("sklearn").__version__,
        "model_version": MODEL_VERSION,
        "trained_at": "2026-11-20T00:00:00+00:00",
        "source": {"fixture": "scripts/make_test_fixture.py"},
        "text": {
            "status": "served",
            "columns": TEXT_COLUMNS,
            "ngram_range": [int(v) for v in tfidf.ngram_range],
            "lowercase": bool(tfidf.lowercase),
            "sublinear_tf": bool(tfidf.sublinear_tf),
            "norm": str(tfidf.norm),
            "token_pattern": str(tfidf.token_pattern),
            "terms": len(terms),
            "vocab": vocab_blob,
            "idf": idf_blob,
        },
        "numeric": numeric,
        "categorical": categorical,
        "classifier": {
            "status": "served",
            "kind": "one_vs_rest_logistic_regression",
            "classes": [int(v) for v in classifier.classes_],
            "labels": LABELS,
            "n_features": int(coef.shape[1]),
            "coef": coef_blob,
            "intercept": intercept_blob,
            "label_type": label_type,
            "probability_normalization": probability_normalization,
        },
        "scoring": {
            "reliability": 0.65,
            "note": "fixture only; not a trained security model",
        },
        "parity": {"file": "parity.json"},
    }
    with open(os.path.join(OUT_DIR, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)

    print(f"wrote {OUT_DIR}")
    print(f"  terms {len(terms)}, numeric {numeric['n_features']}, categorical {categorical['n_features']}, width {coef.shape[1]}")
    print(f"  predicted {predicted.tolist()} ({label_type}, normalisation {probability_normalization})")


if __name__ == "__main__":
    main()
