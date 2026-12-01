import time
from datetime import datetime, timezone
from config import APP_VERSION, RISK_POLICY_VERSION
from core.file_analyzer import analyze_file
from core.feature_extractor import extract_features
from core.yara_scanner import YaraScanner
from core.ml_classifier import MLClassifier

SEVERITY_SCORES = {"info": 0.0, "low": 0.2, "medium": 0.5, "high": 0.8, "critical": 1.0}
CONFIDENCE_WEIGHTS = {"low": 0.4, "medium": 0.7, "high": 1.0, "unknown": 0.4}

def calculate_yara_score(matches):
    return max((
        SEVERITY_SCORES.get(str(m.get("severity", "unknown")).lower(), 0.0) *
        CONFIDENCE_WEIGHTS.get(str(m.get("confidence", "unknown")).lower(), 0.4)
        for m in matches if not m.get("test_only", False)), default=0.0)

def calculate_risk_score(yara_score, ml_score):
    if not 0 <= yara_score <= 1 or not 0 <= ml_score <= 1:
        raise ValueError("Invalid evidence score")
    return 100 * (1 - (1 - yara_score) * (1 - ml_score))

def classify_risk(score, ml_score=0.0, threshold=0.5, yara_score=0.0):
    if not 0 <= score <= 100 or not 0 <= threshold <= 1:
        raise ValueError("Invalid risk score or threshold")
    if ml_score >= threshold or yara_score >= 0.8:
        return "High Risk"
    # Combined heuristic evidence is triage, not a calibrated positive decision.
    if score >= 40 or yara_score >= 0.2:
        return "Needs Review"
    return "Low Risk"

def decision_reasons(classification, ml_score, threshold, yara_score):
    reasons = []
    if ml_score >= threshold:
        reasons.append("ML score meets the validation-selected threshold.")
    if yara_score >= 0.8:
        reasons.append("A high-confidence YARA rule meets the strong-evidence threshold.")
    if not reasons:
        reasons.append("Evidence needs manual review." if classification == "Needs Review"
                       else "No evidence met the configured positive/review thresholds.")
    return reasons

class HybridEngine:
    def __init__(self):
        self.yara = YaraScanner()
        self.ml = MLClassifier()

    def analyze(self, file_path, explain=False):
        started = time.monotonic()
        metadata = analyze_file(file_path)  # Invalid input must fail explicitly.
        features, matches, ml_result, explanation = {}, [], None, []
        errors, timings = [], {}
        ml_features = None

        def predict_file():
            nonlocal ml_features
            ml_features = self.ml.extractor.extract(file_path)
            return self.ml.predict(ml_features)

        for stage, operation in (
            ("pe_features", lambda: extract_features(file_path)),
            ("yara", lambda: self.yara.scan(file_path)),
            ("ml", predict_file)):
            before = time.monotonic()
            try:
                value = operation()
                if stage == "pe_features":
                    features = value
                elif stage == "yara":
                    matches = value
                else:
                    ml_result = value
            except Exception as exc:
                errors.append({"stage": stage, "type": type(exc).__name__, "message": str(exc)})
            timings[stage] = round(time.monotonic() - before, 4)
        # Ensure CLI inputs have not changed between independent file reads.
        from core.file_analyzer import calculate_hashes
        if calculate_hashes(file_path)["sha256"] != metadata["sha256"]:
            errors.append({"stage": "integrity", "type": "FileChanged", "message": "Input changed during analysis"})
        yara_score = calculate_yara_score(matches)
        score, classification = None, "Analysis Incomplete"
        reasons = ["One or more analysis stages failed; no final risk verdict is issued."]
        if not errors:
            score = calculate_risk_score(yara_score, ml_result["malware_score"])
            classification = classify_risk(score, ml_result["malware_score"], ml_result["threshold"], yara_score)
            reasons = decision_reasons(classification, ml_result["malware_score"], ml_result["threshold"], yara_score)
        explanation_error = None
        if explain and ml_result is not None:
            before = time.monotonic()
            try:
                from core.explainability import explain_prediction
                explanation = explain_prediction(self.ml, ml_features)
            except Exception as exc:
                explanation_error = str(exc)
            timings["explanation"] = round(time.monotonic() - before, 4)
        return {
            "version": APP_VERSION, "risk_policy": RISK_POLICY_VERSION,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "status": "incomplete" if errors else "completed",
            "metadata": metadata, "features": features, "yara_matches": matches,
            "yara_score": yara_score, "ml": ml_result,
            "risk_score": round(score, 2) if score is not None else None,
            "score_type": "heuristic_triage_not_probability", "classification": classification,
            "decision_reasons": reasons, "errors": errors,
            "explanation": explanation, "explanation_error": explanation_error,
            "explanation_scale": "ML raw margin (log-odds), not the hybrid score",
            "extractor_runtime": self.ml.extractor.runtime,
            "ruleset_sha256": self.yara.ruleset_sha256,
            "timings_seconds": timings, "duration_seconds": round(time.monotonic() - started, 4)}
