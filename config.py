from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

RULES_DIR = BASE_DIR / "rules"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"
DATASETS_DIR = BASE_DIR / "datasets"

# Đường dẫn dataset và model
DATASET_PATH = DATASETS_DIR / "processed" / "dataset.csv"
MODEL_PATH = MODELS_DIR / "model.joblib"

EVALUATION_PATH = MODELS_DIR / "evaluation.json"

MAX_FILE_SIZE = 20 * 1024 * 1024

YARA_TIMEOUT = 10
ML_THRESHOLD = 0.5

YARA_WEIGHT = 0.4
ML_WEIGHT = 0.6

RANDOM_STATE = 42

# Tự động tạo thư mục nếu chưa tồn tại
for directory in [
    MODELS_DIR,
    REPORTS_DIR,
    DATASET_PATH.parent
]:
    directory.mkdir(parents=True, exist_ok=True)