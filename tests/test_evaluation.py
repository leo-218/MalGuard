import csv
import pytest
from training.evaluate_hybrid import evaluate_manifest, metrics

def test_metrics_respect_confusion_matrix():
    report=metrics([0,0,1,1],[0,1,0,1],[0.1,0.8,0.2,0.9])
    assert report["confusion_matrix"] == [[1,1],[1,1]]
    assert report["false_positive_rate"] == 0.5
    assert report["recall"] == 0.5

def test_single_class_does_not_invent_auc():
    report=metrics([0,0],[0,0],[0.1,0.2])
    assert report["roc_auc"] is None
    assert report["average_precision"] is None

def test_duplicate_samples_rejected_before_scanning(tmp_path):
    sample=tmp_path/"same.exe"
    sample.write_bytes(b"fixture")
    manifest=tmp_path/"manifest.csv"
    manifest.write_text("path,label\nsame.exe,0\nsame.exe,1\n",encoding="utf-8")
    def unexpected(*args,**kwargs):
        pytest.fail("duplicate corpus must be rejected before any scan")
    with pytest.raises(ValueError,match="Duplicate"):
        evaluate_manifest(manifest,unexpected)

def test_failures_reported_separately(tmp_path):
    for name in ("a.exe","b.exe"):
        (tmp_path/name).write_text(name)
    manifest=tmp_path/"manifest.csv"
    manifest.write_text("path,label\na.exe,0\nb.exe,1\n",encoding="utf-8")
    def analyzer(path,explain=False):
        if path.name == "b.exe":
            raise TimeoutError("timeout")
        return {"status":"completed","ml":{"malware_score":0.1,"prediction":0,"threshold":0.75},
                "yara_score":0,"risk_score":10,"classification":"Low Risk","duration_seconds":1}
    report=evaluate_manifest(manifest,analyzer)
    assert report["samples"] == 2
    assert report["completed"] == 1
    assert report["failure_rate"] == 0.5
    assert report["comparison"]["hybrid"]["confusion_matrix"] == [[1,0],[0,0]]
