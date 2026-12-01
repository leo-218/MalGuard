import io
import pytest
from core.analysis_service import AnalysisUnavailable
from web.app import create_app

def result():
    return {
        "version":"2.1","status":"completed",
        "metadata":{"file_name":"sample.exe","sha256":"a"*64},
        "features":{},"yara_matches":[],"yara_score":0,
        "ml":{"malware_score":0.1,"threshold":0.75,"model_name":"LightGBM","demo":False},
        "risk_score":10.0,"classification":"Low Risk","explanation":[],
        "explanation_error":None,"decision_reasons":[],"errors":[]}

@pytest.fixture
def client():
    app=create_app({"TESTING":True,"SECRET_KEY":"test-secret","SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:","ACCESS_TOKEN":""},
                   analyzer=lambda *a,**k:result())
    return app.test_client()

def token(client,path="/"):
    assert client.get(path).status_code == 200
    with client.session_transaction() as session:
        return session["csrf_token"]

def test_home_and_liveness_without_model_initialization(client):
    assert client.get("/").status_code == 200
    response=client.get("/health")
    assert response.json["status"] == "alive"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"

def test_scan_requires_csrf(client):
    response=client.post("/scan",data={"file":(io.BytesIO(b"data"),"file.exe")})
    assert response.status_code == 400

def test_unicode_csrf_is_rejected_cleanly(client):
    token(client)
    assert client.post("/scan",data={"csrf_token":"sai mã"}).status_code == 400

def test_file_is_required(client):
    assert client.post("/scan",data={"csrf_token":token(client)}).status_code == 400

def test_unsupported_extension(client):
    assert client.post("/scan",data={"csrf_token":token(client),"file":(io.BytesIO(b"data"),"test.txt")}).status_code == 400

def test_upload_persist_render_export(client,pe_bytes):
    response=client.post("/scan",data={"csrf_token":token(client),"file":(io.BytesIO(pe_bytes),"fixture.exe")})
    assert response.status_code == 302
    page=client.get(response.location)
    assert page.status_code == 200
    assert b"LightGBM" in page.data
    report=client.get("/report/1")
    assert report.json["metadata"]["file_name"] == "fixture.exe"
    assert report.json["classification"] == "Low Risk"
    assert report.headers["Content-Disposition"].startswith("attachment;")

@pytest.mark.parametrize("error,status",[(ValueError("bad PE"),400),(TimeoutError("late"),504),
                                        (AnalysisUnavailable("missing model"),503),(RuntimeError("database"),500)])
def test_error_statuses(error,status,pe_bytes):
    def failed(*args,**kwargs):
        raise error
    app=create_app({"TESTING":True,"SECRET_KEY":"test","SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:","ACCESS_TOKEN":""},analyzer=failed)
    client=app.test_client()
    data={"csrf_token":token(client),"file":(io.BytesIO(pe_bytes),"fixture.exe")}
    assert client.post("/scan",data=data).status_code == status

def test_large_request_has_413(client):
    csrf=token(client)
    client.application.config["MAX_CONTENT_LENGTH"]=100
    response=client.post("/scan",data={"csrf_token":csrf,"file":(io.BytesIO(b"x"*200),"large.exe")})
    assert response.status_code == 413

def test_history_requires_login_when_access_token_enabled(pe_bytes):
    app=create_app({"TESTING":True,"SECRET_KEY":"test","SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:","ACCESS_TOKEN":"mã bí mật"},
                   analyzer=lambda *a,**k:result())
    client=app.test_client()
    assert client.get("/").location.endswith("/login")
    assert client.get("/report/1").location.endswith("/login")
    csrf=token(client,"/login")
    assert client.post("/login",data={"csrf_token":csrf,"token":"wrong"}).status_code == 401
    assert client.post("/login",data={"csrf_token":csrf,"token":"mã bí mật"}).status_code == 302
    assert client.get("/").status_code == 200
    client.post("/logout",data={"csrf_token":token(client)})
    assert client.get("/").location.endswith("/login")

def test_incomplete_result_has_no_numeric_verdict(pe_bytes):
    partial=result()
    partial.update(status="incomplete",risk_score=None,classification="Analysis Incomplete",ml=None,
                   errors=[{"stage":"ml","type":"TimeoutError","message":"worker timed out"}])
    app=create_app({"TESTING":True,"SECRET_KEY":"test","SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:","ACCESS_TOKEN":""},
                   analyzer=lambda *a,**k:partial)
    client=app.test_client()
    response=client.post("/scan",data={"csrf_token":token(client),"file":(io.BytesIO(pe_bytes),"fixture.exe")})
    page=client.get(response.location)
    assert page.status_code == 200
    assert b"Analysis Incomplete" in page.data
    assert b"None/100" not in page.data
    assert client.get("/report/1").json["risk_score"] is None

def test_missing_report(client):
    assert client.get("/result/999").status_code == 404
