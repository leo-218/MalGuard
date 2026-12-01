import json
import subprocess
import sys
import numpy as np
import pytest
from core.ember_extractor import EmberExtractor, validate_worker_info
from core.feature_schema import ember_feature_names
from core.ml_classifier import MLClassifier

def test_feature_names_match_ember_order():
    names = ember_feature_names()
    assert len(names) == len(set(names)) == 2381
    assert names[512] == "strings.count"
    assert names[616] == "general.size"
    assert names[626] == "header.timestamp"
    assert names[688] == "sections.count"
    assert names[943] == "imports.libraries.hash_bucket[0]"
    assert names[2223] == "exports.hash_bucket[0]"
    assert names[2351] == "directories.export.size"

@pytest.mark.parametrize("key", ["feature_version", "feature_dim", "lief_version", "sklearn_version", "extractor_sha256", "numpy_version"])
def test_worker_mismatch_rejected(key):
    with pytest.raises(ValueError, match=key):
        validate_worker_info({key:"wrong"}, {key:"expected"})

def test_main_environment_lief_is_not_part_of_contract():
    validate_worker_info({"lief_version":"0.10.1"}, {"lief_version":"0.10.1"})

@pytest.mark.parametrize("features", [np.zeros(2380), np.zeros((2,2381)), np.full(2381,np.nan), np.full(2381,np.inf)])
def test_input_rejects_wrong_shape_and_nonfinite(features):
    classifier = object.__new__(MLClassifier)
    with pytest.raises(ValueError):
        classifier.prepare_input(features)

def test_worker_timeout_is_explicit(monkeypatch):
    extractor = EmberExtractor(python_executable=sys.executable)
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("worker", 1)
    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(TimeoutError):
        extractor.check_runtime()

def test_worker_malformed_response(monkeypatch):
    extractor = EmberExtractor(python_executable=sys.executable)
    monkeypatch.setattr(subprocess, "run", lambda *a,**k: subprocess.CompletedProcess([],0,"not json",""))
    with pytest.raises(RuntimeError, match="response"):
        extractor.check_runtime()

def test_worker_nonzero_exit(monkeypatch):
    extractor = EmberExtractor(python_executable=sys.executable)
    monkeypatch.setattr(subprocess, "run", lambda *a,**k: subprocess.CompletedProcess([],1,"","parse failed"))
    with pytest.raises(RuntimeError, match="parse failed"):
        extractor.check_runtime()

def test_native_model_checksum_rejected(tmp_path):
    model = tmp_path / "model.txt"
    model.write_text("modified",encoding="utf-8")
    metadata = tmp_path / "meta.json"
    metadata.write_text(json.dumps({
        "artifact_version":1,"feature_version":2,"feature_dim":2381,"objective":"binary",
        "extractor":dict.fromkeys(["feature_version","feature_dim","extractor_sha256","lief_version","sklearn_version","numpy_version"],"expected"),
        "model_sha256":"bad","threshold":0.5}),encoding="utf-8")
    with pytest.raises(ValueError,match="checksum"):
        MLClassifier(model,metadata)
