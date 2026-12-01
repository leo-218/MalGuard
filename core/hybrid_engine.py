from core.file_analyzer import analyze_file
from core.feature_extractor import extract_features
from core.yara_scanner import YaraScanner
from core.ml_classifier import MLClassifier
from core.explainability import explain_prediction

from config import YARA_WEIGHT, ML_WEIGHT


SEVERITY_SCORES = {
    "info": 0.0,
    "low": 0.2,
    "medium": 0.5,
    "high": 0.8,
    "critical": 1.0
}


def calculate_yara_score(matches):

    scores = []

    for match in matches:

        # Không tính rule kiểm thử vào điểm rủi ro
        if match.get("test_only", False):
            continue

        severity = match.get(
            "severity", "unknown"
        ).lower()

        scores.append(
            SEVERITY_SCORES.get(severity, 0.0)
        )

    return max(scores, default=0.0)


def classify_risk(score):

    if score >= 75:
        return "High Risk"

    if score >= 40:
        return "Needs Review"

    return "Low Risk"


class HybridEngine:

    def __init__(self):

        # Khởi tạo hai engine một lần
        self.yara = YaraScanner()
        self.ml = MLClassifier()

    def analyze(self, file_path, explain=False):

        # Bước 1: Phân tích metadata
        metadata = analyze_file(file_path)

        # Bước 2: Trích xuất đặc trưng PE
        features = extract_features(file_path)

        # Bước 3: Quét YARA
        yara_matches = self.yara.scan(file_path)

        yara_score = calculate_yara_score(
            yara_matches
        )

        # Bước 4: Machine Learning prediction
        ml_result = self.ml.predict(features)

        ml_score = ml_result["malware_score"]

        # Bước 5: Kết hợp hai phương pháp
        risk_score = 100 * (
            YARA_WEIGHT * yara_score
            + ML_WEIGHT * ml_score
        )

        classification = classify_risk(risk_score)

        # Không đưa ra kết luận bảo mật thực tế
        # nếu model chỉ được huấn luyện bằng demo.
        if ml_result["demo"]:
            classification = "Demo - " + classification

        explanation = []

        if explain:
            explanation = explain_prediction(
                self.ml,
                features
            )
        
        return {
            "metadata": metadata,
            "features": features,
            "yara_matches": yara_matches,
            "yara_score": yara_score,
            "ml": ml_result,
            "risk_score": round(risk_score, 2),
            "classification": classification,
            "explanation": explanation
        }