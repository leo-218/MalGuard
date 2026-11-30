from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

RULES_DIR = BASE_DIR / "rules"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"
DATASETS_DIR = BASE_DIR / "datasets"

MAX_FILE_SIZE = 20 * 1024 * 1024

YARA_TIMEOUT = 10

ML_THRESHOLD = 0.5

YARA_WEIGHT = 0.4
ML_WEIGHT = 0.6