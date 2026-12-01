"""Compare YARA / ML / Hybrid on an independently labelled local PE corpus.

CSV columns: path,label (0=benign, 1=malware). Paths relative to the CSV directory.
Samples are read as data, never executed. Incomplete analyses are counted, not
silently reclassified as benign. This command does not tune thresholds.
"""
import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
from sklearn.metrics import confusion_matrix, accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score
from config import REPORTS_DIR, RISK_POLICY_VERSION
from core.analysis_service import analyze_in_subprocess
from core.file_analyzer import calculate_hashes

def metrics(labels, predictions, scores):
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    both = len(set(labels)) == 2
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "false_positive_rate": float(fp / max(tn + fp, 1)),
        "false_negative_rate": float(fn / max(tp + fn, 1)),
        "roc_auc": float(roc_auc_score(labels, scores)) if both else None,
        "average_precision": float(average_precision_score(labels, scores)) if both else None,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]]}

def evaluate_manifest(manifest, analyzer=analyze_in_subprocess):
    manifest = Path(manifest).resolve()
    with manifest.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if not rows:
        raise ValueError("Manifest contains no samples")
    samples, hashes = [], set()
    for index, row in enumerate(rows, 2):
        if row.get("label") not in ("0", "1") or not row.get("path"):
            raise ValueError("Invalid path/label on CSV line {}".format(index))
        path = Path(row["path"])
        if not path.is_absolute():
            path = manifest.parent / path
        digest = calculate_hashes(path)["sha256"]
        if digest in hashes:
            raise ValueError("Duplicate SHA-256 in evaluation corpus: " + digest)
        hashes.add(digest)
        samples.append((path, int(row["label"]), digest))
    results, completed, failures = [], [], []
    for path, label, digest in samples:
        record = {"path": str(path), "label": label, "sha256": digest}
        try:
            result = analyzer(path, explain=False)
            record["status"] = result["status"]
            if result["status"] != "completed":
                record["errors"] = result["errors"]
                failures.append(record)
            else:
                record.update(
                    ml_score=result["ml"]["malware_score"], ml_prediction=result["ml"]["prediction"],
                    ml_threshold=result["ml"]["threshold"],
                    yara_score=result["yara_score"], yara_prediction=int(result["yara_score"] >= 0.8),
                    hybrid_score=result["risk_score"] / 100,
                    hybrid_prediction=int(result["classification"] == "High Risk"),
                    classification=result["classification"],
                    duration_seconds=result["duration_seconds"],
                    model_sha256=result["ml"].get("model_sha256"),
                    ruleset_sha256=result.get("ruleset_sha256"))
                completed.append(record)
        except Exception as exc:
            record.update(status="failed", error=str(exc))
            failures.append(record)
        results.append(record)
    comparison = {}
    if completed:
        labels = [r["label"] for r in completed]
        for method in ("yara", "ml", "hybrid"):
            comparison[method] = metrics(labels, [r[method + "_prediction"] for r in completed],
                                         [r[method + "_score"] for r in completed])
    times = [r["duration_seconds"] for r in completed]
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "risk_policy": RISK_POLICY_VERSION, "thresholds_tuned_on_this_corpus": False,
        "yara_positive_threshold": 0.8,
        "samples": len(samples), "completed": len(completed), "failed_or_incomplete": len(failures),
        "failure_rate": len(failures) / len(samples),
        "metrics_scope": "Completed samples only; failure rate must be reported alongside metrics",
        "needs_review_count": sum(r["classification"] == "Needs Review" for r in completed),
        "comparison": comparison,
        "latency_seconds": {"median": float(np.median(times)), "p95": float(np.percentile(times, 95))} if times else None,
        "results": results}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_manifest(args.manifest)
    output = args.output or REPORTS_DIR / ("hybrid_evaluation_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") + ".json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k != "results"}, indent=2))
    print("Report:", output)
    return 0 if report["completed"] and not report["failed_or_incomplete"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
