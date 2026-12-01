"""Write deterministic golden outputs for the NEXUS bundle.

The training project is treated as read-only: this script only reads the ONNX
files and the manifest, runs them through onnxruntime, and stores the outputs in
`engine/nexus/tests/fixtures/nexus_golden.json`. The Rust runtime then has to
reproduce those numbers through `tract` within 1e-5.

    ~/securitai-aitraining/.venv/bin/python scripts/make_nexus_golden.py
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import onnxruntime as ort

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = Path.home() / "securitai-aitraining" / "artifacts" / "nexus"
OUT = ROOT / "engine" / "nexus" / "tests" / "fixtures" / "nexus_golden.json"


def pattern(n: int) -> list[float]:
    return [((index % 7) - 3) / 7.0 for index in range(n)]


def main() -> int:
    manifest = json.loads((BUNDLE / "nexus_bundle.json").read_text())
    entries = {}

    for model_id, entry in sorted(manifest["models"].items()):
        path = BUNDLE / "models" / entry["onnx"]
        session = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        inputs = {item.name: item for item in session.get_inputs()}

        if model_id == "A_static_ember":
            feeds = {"features": np.asarray([pattern(97)], dtype="float32")}
        elif model_id == "B_temporal_cse2018":
            feeds = {"sequence": np.asarray([[pattern(12) for _ in range(16)]], dtype="float32")}
        elif model_id == "C_flow_cicids2017":
            feeds = {"features": np.asarray([pattern(24)], dtype="float32")}
        elif model_id == "C_flow_unsw_nb15":
            feeds = {"features": np.asarray([pattern(26)], dtype="float32")}
        elif model_id == "F_http_sequence":
            raw = np.asarray([[pattern(16) for _ in range(16)]], dtype="float32")
            mean = np.asarray(entry["preprocessing"]["mean"], dtype="float32")
            std = np.asarray(entry["preprocessing"]["std"], dtype="float32")
            feeds = {"events": ((raw - mean) / std).astype("float32")}
        elif model_id == "D_semantic_hdfs":
            feeds = {"tokens": np.asarray([[index % 34 for index in range(32)]], dtype="int64")}
        elif model_id.startswith("E_graph"):
            width = 5 if model_id.endswith("hdfs") else 17
            nodes, edges = 4, 3
            feeds = {
                "x": np.asarray([pattern(width)] * nodes, dtype="float32"),
                "src": np.asarray([0, 0, 1], dtype="int64")[:edges],
                "dst": np.asarray([1, 2, 3], dtype="int64")[:edges],
                "weight": np.asarray([1.0, 2.0, 3.0], dtype="float32")[:edges],
            }
        else:
            raise SystemExit(f"no golden recipe for {model_id}")

        outputs = session.run(None, feeds)
        names = [item.name for item in session.get_outputs()]
        entries[model_id] = {
            "sha256": entry["sha256"],
            "inputs": {
                ("sequence" if model_id == "F_http_sequence" else key): value.tolist()
                for key, value in feeds.items()
            },
            "outputs": {
                name: np.asarray(value).astype("float64").ravel().tolist()
                for name, value in zip(names, outputs)
                if value.dtype != np.int64
            },
            "runtime": f"onnxruntime {ort.__version__}",
        }
        print(f"{model_id:22} -> { {k: len(v) for k, v in entries[model_id]['outputs'].items()} }")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(entries, indent=2) + "\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
