"""Read-only environment/model readiness checks. Run with the main Python."""
import argparse
import importlib.metadata
import json
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, help="Optional PE file for an end-to-end static scan")
    args = parser.parse_args()
    checks, errors = {}, []
    checks["main_python"] = {"version": sys.version.split()[0], "executable": sys.executable}
    if sys.version_info[:2] != (3, 11):
        errors.append("Main environment must use tested Python 3.11")
    for name in ("numpy", "lightgbm", "pefile", "yara-python", "Flask", "Flask-SQLAlchemy", "shap", "pytest"):
        try:
            checks[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            errors.append("Missing main dependency: " + name)
    try:
        from core.ml_classifier import MLClassifier
        import numpy as np
        classifier = MLClassifier()
        checks["worker"] = classifier.extractor.check_runtime()
        checks["model"] = classifier.predict(np.zeros(2381, dtype=np.float32))
    except Exception as exc:
        errors.append("Model / worker: " + str(exc))
    try:
        from core.yara_scanner import YaraScanner
        scanner = YaraScanner()
        checks["yara"] = {"rules": scanner.rule_count, "files": scanner.rule_file_count,
                          "ruleset_sha256": scanner.ruleset_sha256}
    except Exception as exc:
        errors.append("YARA: " + str(exc))
    if args.sample and not errors:
        try:
            from core.analysis_service import analyze_in_subprocess
            result = analyze_in_subprocess(args.sample, explain=True)
            checks["sample"] = {k: result[k] for k in
                                ("status", "classification", "risk_score", "duration_seconds", "explanation_error")}
            if result["status"] != "completed" or result["explanation_error"]:
                errors.append("End-to-end sample check did not complete including SHAP")
        except Exception as exc:
            errors.append("Sample: " + str(exc))
    print(json.dumps({"ok": not errors, "checks": checks, "errors": errors}, indent=2, ensure_ascii=True))
    return 1 if errors else 0

if __name__ == "__main__":
    raise SystemExit(main())
