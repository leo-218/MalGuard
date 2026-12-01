import os
from pathlib import Path
import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("MALGUARD_RUN_INTEGRATION") != "1",
                       reason="Set MALGUARD_RUN_INTEGRATION=1 to exercise real model/worker/SHAP")]

def test_real_supervised_scan_and_shap():
    from core.analysis_service import analyze_in_subprocess
    sample=Path(os.environ.get("MALGUARD_TEST_PE",r"C:\Windows\System32\notepad.exe"))
    if not sample.is_file():
        pytest.skip("Set MALGUARD_TEST_PE to a known PE fixture")
    result=analyze_in_subprocess(sample,explain=True)
    assert result["status"] == "completed"
    assert result["errors"] == []
    assert result["metadata"]["file_name"] == sample.name
    assert result["explanation_error"] is None
    assert result["explanation"]
    assert result["extractor_runtime"]["lief_version"].startswith("0.10.1")
    assert len(result["ml"]["model_sha256"]) == 64

def test_real_supervisor_timeout(pe_file):
    from core.analysis_service import analyze_in_subprocess
    with pytest.raises(TimeoutError):
        analyze_in_subprocess(pe_file,timeout=0.001)
