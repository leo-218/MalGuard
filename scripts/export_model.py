"""Run in the legacy environment. Only migrate a trusted local joblib artifact."""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

def export_native(artifact, output_dir):
    import lief
    import lightgbm
    import numpy as np
    import sklearn
    from config import EMBER_FEATURE_DIM, EMBER_FEATURE_VERSION, EXTRACTOR_PATH
    if artifact.get("feature_dim") != EMBER_FEATURE_DIM or artifact.get("feature_version") != EMBER_FEATURE_VERSION:
        raise ValueError("Legacy model schema mismatch")
    if artifact["lief_version"] != lief.__version__:
        raise ValueError("Export with the original training LIEF environment")
    if list(artifact["model"].classes_) != [0, 1]:
        raise ValueError("Expected binary classes [0, 1]")
    booster = artifact["model"].booster_
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "ember_model.txt"
    metadata_path = output_dir / "ember_model.meta.json"
    # Writing through Python avoids native-library Unicode path issues on Windows.
    model_text = booster.model_to_string()
    model_bytes = model_text.encode("utf-8")
    rng = np.random.RandomState(42)
    X = np.vstack([np.zeros((1, EMBER_FEATURE_DIM), dtype=np.float32),
                   rng.random_sample((8, EMBER_FEATURE_DIM)).astype(np.float32)])
    expected = artifact["model"].predict_proba(X)[:, 1]
    native = lightgbm.Booster(model_str=model_text)
    actual = native.predict(X, num_threads=1)
    if not np.allclose(expected, actual, rtol=1e-10, atol=1e-12):
        raise ValueError("Native model parity check failed")
    metadata = {
        "artifact_version": 1, "model_name": artifact["model_name"],
        "dataset": artifact["dataset"], "feature_dim": EMBER_FEATURE_DIM,
        "feature_version": EMBER_FEATURE_VERSION, "threshold": float(artifact["threshold"]),
        "demo": bool(artifact.get("demo", False)), "objective": "binary",
        "model_sha256": hashlib.sha256(model_bytes).hexdigest(),
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "training_lightgbm_version": lightgbm.__version__,
        "extractor": {
            "feature_version": EMBER_FEATURE_VERSION, "feature_dim": EMBER_FEATURE_DIM,
            "lief_version": lief.__version__, "sklearn_version": sklearn.__version__,
            "numpy_version": np.__version__,
            "extractor_sha256": hashlib.sha256(EXTRACTOR_PATH.read_bytes()).hexdigest()},
        "parity": {"vectors": len(X), "max_absolute_difference": float(np.max(np.abs(expected-actual)))},
    }
    temp_model = model_path.with_suffix(".txt.tmp")
    temp_meta = metadata_path.with_suffix(".json.tmp")
    temp_model.write_bytes(model_bytes)
    temp_meta.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    os.replace(str(temp_model), str(model_path))
    os.replace(str(temp_meta), str(metadata_path))
    return metadata

def main():
    if sys.version_info[:2] != (3, 7):
        raise RuntimeError("Use .venv-ember Python 3.7: scripts/run.ps1 export")
    import joblib
    from config import EMBER_MODEL_PATH, MODELS_DIR
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=EMBER_MODEL_PATH)
    parser.add_argument("--output-dir", type=Path, default=MODELS_DIR)
    args = parser.parse_args()
    metadata = export_native(joblib.load(args.source), args.output_dir)
    print(json.dumps(metadata, indent=2))

if __name__ == "__main__":
    main()
