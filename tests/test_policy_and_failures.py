from types import SimpleNamespace
import numpy as np
import pytest
from core.hybrid_engine import HybridEngine, classify_risk, calculate_risk_score
from core.analysis_service import analyze_in_subprocess
import core.hybrid_engine as module

def test_heuristic_fusion_does_not_bypass_ml_threshold():
    score=calculate_risk_score(0.2,0.69)
    assert score > 75
    assert classify_risk(score,0.69,0.7442413916456229,0.2) == "Needs Review"

def test_strong_yara_can_raise_risk_independently():
    assert classify_risk(80,0,0.75,0.8) == "High Risk"

def test_partial_failure_never_becomes_low_risk(pe_file,monkeypatch):
    engine=object.__new__(HybridEngine)
    engine.yara=SimpleNamespace(scan=lambda p:[],ruleset_sha256="test")
    def failed(path):
        raise TimeoutError("worker timed out")
    engine.ml=SimpleNamespace(extractor=SimpleNamespace(extract=failed,runtime=None))
    result=engine.analyze(pe_file)
    assert result["status"] == "incomplete"
    assert result["classification"] == "Analysis Incomplete"
    assert result["risk_score"] is None
    assert result["errors"][0]["stage"] == "ml"

def test_shap_failure_preserves_detection(pe_file,monkeypatch):
    engine=object.__new__(HybridEngine)
    engine.yara=SimpleNamespace(scan=lambda p:[],ruleset_sha256="test")
    engine.ml=SimpleNamespace(
        extractor=SimpleNamespace(extract=lambda p:np.zeros(2381),runtime={}),
        predict=lambda f:{"malware_score":0.1,"threshold":0.75})
    import core.explainability
    def failed(*args):
        raise RuntimeError("optional explanation failed")
    monkeypatch.setattr(core.explainability,"explain_prediction",failed)
    result=engine.analyze(pe_file,explain=True)
    assert result["status"] == "completed"
    assert result["classification"] == "Low Risk"
    assert result["explanation_error"] == "optional explanation failed"

def test_supervisor_timeout_kills_process_tree(pe_file,monkeypatch):
    import subprocess
    import core.analysis_service as service
    process=SimpleNamespace(communicate=lambda **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("worker",1)))
    monkeypatch.setattr(service.subprocess,"Popen",lambda *a,**k:process)
    stopped=[]
    monkeypatch.setattr(service,"stop_process_tree",lambda p:stopped.append(p))
    with pytest.raises(TimeoutError):
        analyze_in_subprocess(pe_file,timeout=0.01)
    assert stopped == [process]
