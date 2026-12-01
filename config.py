"""Configuration shared with Python 3.7; no import side effects."""
import os
from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent
APP_VERSION = "2.1"
RISK_POLICY_VERSION = "hybrid-review-v1"
RULES_DIR = BASE_DIR / "rules"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = Path(os.environ.get("MALGUARD_REPORTS_DIR", str(BASE_DIR / "reports"))).resolve()
DATASETS_DIR = BASE_DIR / "datasets"
DATABASE_PATH = Path(os.environ.get("MALGUARD_DATABASE", str(BASE_DIR / "malguard.db"))).resolve()
DATASET_PATH = DATASETS_DIR / "processed" / "dataset.csv"
MODEL_PATH = MODELS_DIR / "model.joblib"  # Synthetic demo only.
EVALUATION_PATH = MODELS_DIR / "evaluation.json"
EMBER_DIR = Path(os.environ.get("MALGUARD_EMBER_DATASET", str(DATASETS_DIR / "ember2018"))).resolve()
EMBER_MODEL_PATH = MODELS_DIR / "ember_model.joblib"  # Legacy migration input.
EMBER_NATIVE_PATH = MODELS_DIR / "ember_model.txt"
EMBER_METADATA_PATH = MODELS_DIR / "ember_model.meta.json"
EMBER_EVALUATION_PATH = MODELS_DIR / "ember_evaluation.json"
EMBER_FEATURE_VERSION = 2
EMBER_FEATURE_DIM = 2381
EMBER_LIEF_VERSION = "0.10.1"
EXTRACTOR_PATH = BASE_DIR / "vendor" / "ember_features.py"
_default_python = BASE_DIR / ".venv-ember" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
EMBER_PYTHON = Path(os.environ.get("MALGUARD_EMBER_PYTHON", str(_default_python))).expanduser().resolve()
MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_REQUEST_SIZE = MAX_FILE_SIZE + 1024 * 1024  # Multipart overhead.
YARA_TIMEOUT = 10
EMBER_TIMEOUT = int(os.environ.get("MALGUARD_EMBER_TIMEOUT", "120"))
ANALYSIS_TIMEOUT = int(os.environ.get("MALGUARD_ANALYSIS_TIMEOUT", "180"))
if min(EMBER_TIMEOUT, ANALYSIS_TIMEOUT) <= 0:
    raise ValueError("Analysis timeouts must be positive")
RANDOM_STATE = 42
TARGET_FPR = 0.01  # ML validation target, not a Hybrid/deployment guarantee.
MAX_TRAIN_SAMPLES = 100_000
MAX_TEST_SAMPLES = 30_000
