import joblib
import pandas as pd

from config import MODEL_PATH, ML_THRESHOLD
from training.schema import FEATURE_NAMES


class MLClassifier:

    def __init__(self):

        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                "Model not found. Train the model first."
            )

        # Chỉ tải model do chính mình tạo ra
        artifact = joblib.load(MODEL_PATH)

        self.model = artifact["model"]
        self.model_name = artifact["model_name"]
        self.feature_names = artifact["feature_names"]
        self.demo = artifact["demo"]

        # Kiểm tra tính tương thích của schema
        if self.feature_names != FEATURE_NAMES:
            raise ValueError("Feature schema mismatch")

    def prepare_input(self, features):

        # Chuyển dictionary thành DataFrame một dòng
        return pd.DataFrame(
            [features],
            columns=self.feature_names
        )

    def predict(self, features):

        X = self.prepare_input(features)

        probabilities = self.model.predict_proba(X)[0]

        # Tìm vị trí của class malware (label = 1)
        index = list(self.model.classes_).index(1)

        malware_score = float(probabilities[index])

        return {
            "model_name": self.model_name,
            "malware_score": malware_score,
            "prediction": int(
                malware_score >= ML_THRESHOLD
            ),
            "demo": self.demo
        }