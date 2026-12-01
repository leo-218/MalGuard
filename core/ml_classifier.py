"""Native LightGBM inference: no pickle, LIEF or EMBER imports in the app."""
import hashlib
import json
from pathlib import Path
import lightgbm as lgb
import numpy as np
from config import EMBER_NATIVE_PATH, EMBER_METADATA_PATH, EMBER_FEATURE_DIM, EMBER_FEATURE_VERSION
from core.ember_extractor import EmberExtractor
from core.feature_schema import ember_feature_names

class MLClassifier:
    def __init__(self, model_path=None, metadata_path=None):
        path = Path(model_path or EMBER_NATIVE_PATH)
        meta_path = Path(metadata_path or EMBER_METADATA_PATH)
        if not path.is_file() or not meta_path.is_file():
            raise FileNotFoundError("Native EMBER model missing. Run scripts/export_model.py with .venv-ember Python.")
        artifact = json.loads(meta_path.read_text(encoding="utf-8"))
        if artifact.get("artifact_version") != 1:
            raise ValueError("Unsupported model artifact version")
        if artifact.get("feature_version") != EMBER_FEATURE_VERSION or artifact.get("feature_dim") != EMBER_FEATURE_DIM:
            raise ValueError("Feature schema mismatch")
        if artifact.get("objective") != "binary":
            raise ValueError("Expected a binary malware model")
        required = {"feature_version", "feature_dim", "extractor_sha256", "lief_version", "sklearn_version", "numpy_version"}
        if not required.issubset(artifact.get("extractor", {})):
            raise ValueError("Incomplete extractor metadata")
        if hashlib.sha256(path.read_bytes()).hexdigest() != artifact.get("model_sha256"):
            raise ValueError("Model checksum mismatch")
        if not 0 <= float(artifact["threshold"]) <= 1:
            raise ValueError("Invalid ML threshold")
        self.model = lgb.Booster(model_str=path.read_text(encoding="utf-8"))
        if self.model.num_feature() != EMBER_FEATURE_DIM or self.model.num_model_per_iteration() != 1:
            raise ValueError("Expected a binary EMBER model")
        self.metadata = artifact
        self.model_name = artifact["model_name"]
        self.threshold = float(artifact["threshold"])
        self.dataset = artifact["dataset"]
        self.demo = bool(artifact.get("demo", False))
        self.feature_names = ember_feature_names()
        self.extractor = EmberExtractor(expected=artifact["extractor"])

    def prepare_input(self, features):
        X = np.asarray(features, dtype=np.float32)
        if X.shape == (EMBER_FEATURE_DIM,):
            X = X.reshape(1, -1)
        if X.shape != (1, EMBER_FEATURE_DIM) or not np.isfinite(X).all():
            raise ValueError("Feature schema mismatch or non-finite feature values")
        return X

    def predict(self, features):
        probability = float(self.model.predict(self.prepare_input(features), num_threads=1)[0])
        if not 0 <= probability <= 1:
            raise ValueError("Invalid model probability")
        return {
            "model_name": self.model_name, "dataset": self.dataset,
            "malware_score": probability, "threshold": self.threshold,
            "prediction": int(probability >= self.threshold), "demo": self.demo,
            "model_sha256": self.metadata["model_sha256"], "feature_version": EMBER_FEATURE_VERSION}
