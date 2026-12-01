import errno
import io
import json
from pathlib import Path
from types import SimpleNamespace
import pytest

from core.analysis_service import analyze_in_subprocess
from core.input_errors import InputFileAccessError
from web.app import create_app
from werkzeug.datastructures import FileStorage

def test_exact_errno_22_on_input_read_is_reported_before_worker(pe_file,monkeypatch):
    original_open = Path.open
    def blocked_open(path,*args,**kwargs):
        if path == pe_file:
            raise OSError(errno.EINVAL, "Invalid argument", str(path))
        return original_open(path,*args,**kwargs)
    monkeypatch.setattr(Path,"open",blocked_open)
    def unexpected(*args,**kwargs):
        pytest.fail("Parser must not start when the input cannot be read")
    monkeypatch.setattr("core.analysis_service.subprocess.Popen",unexpected)
    with pytest.raises(InputFileAccessError) as caught:
        analyze_in_subprocess(pe_file)
    assert caught.value.error_number == errno.EINVAL
    assert caught.value.operation == "input_read"
    assert caught.value.status_code == 422

def test_worker_access_error_is_preserved(pe_file,monkeypatch):
    def fake_process(command,**kwargs):
        Path(command[5]).write_text(json.dumps({
            "ok":False,"kind":"file_access","operation":"worker_input",
            "errno":22,"winerror":225}),encoding="utf-8")
        return SimpleNamespace(returncode=0,communicate=lambda **k:("",""))
    monkeypatch.setattr("core.analysis_service.subprocess.Popen",fake_process)
    with pytest.raises(InputFileAccessError) as caught:
        analyze_in_subprocess(pe_file)
    assert caught.value.windows_error == 225
    assert "Windows" in caught.value.user_message

def make_client(analyzer):
    app = create_app({"TESTING":True,"SECRET_KEY":"test-file-access",
                      "SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:","ACCESS_TOKEN":""},
                     analyzer=analyzer)
    return app.test_client()

def upload(client,pe_bytes):
    client.get("/")
    with client.session_transaction() as session:
        csrf=session["csrf_token"]
    return client.post("/scan",data={"csrf_token":csrf,
                       "file":(io.BytesIO(pe_bytes),"fixture.exe")})

@pytest.mark.parametrize("error,status",[
    (InputFileAccessError("input_read",22),422),
    (InputFileAccessError("worker_input",22,225),422),
    (OSError(errno.EINVAL,"Invalid argument"),422),
    (PermissionError(errno.EACCES,"Access denied"),422),
    (OSError(errno.ENOSPC,"No space left"),507),
])
def test_web_file_access_failure_has_no_false_verdict(error,status,pe_bytes):
    def blocked(*args,**kwargs):
        raise error
    client=make_client(blocked)
    response=upload(client,pe_bytes)
    assert response.status_code == status
    assert "không có kết luận rủi ro" in response.get_data(as_text=True)
    assert "Không thể hoàn tất yêu cầu" in response.get_data(as_text=True)
    # A failed access must not leave a record or permanently hold the scan gate.
    with client.application.app_context():
        from web.database import AnalysisRecord
        assert AnalysisRecord.query.count() == 0
    assert upload(client,pe_bytes).status_code == status

def test_upload_write_block_is_also_handled(pe_bytes,monkeypatch):
    def blocked_save(*args,**kwargs):
        raise OSError(errno.EINVAL,"Invalid argument")
    monkeypatch.setattr(FileStorage,"save",blocked_save)
    def unexpected(*args,**kwargs):
        pytest.fail("Analyzer cannot run when upload saving failed")
    response=upload(make_client(unexpected),pe_bytes)
    assert response.status_code == 422
    assert "antivirus" in response.get_data(as_text=True)

def test_errno_22_is_not_claimed_to_prove_antivirus_detection():
    error=InputFileAccessError("input_read",errno.EINVAL)
    assert "có thể" in error.user_message
    assert "Windows báo file chứa mã độc" not in error.user_message

def test_missing_cli_input_stays_a_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyze_in_subprocess(tmp_path/"missing.exe")
