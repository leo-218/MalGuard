import hmac
import os
import secrets
import tempfile
import threading
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, jsonify, session
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename
from config import DATABASE_PATH, MAX_REQUEST_SIZE, APP_VERSION
from core.analysis_service import analyze_in_subprocess, AnalysisUnavailable
from core.input_errors import InputFileAccessError
from web.database import db, AnalysisRecord

def create_app(test_config=None, analyzer=None):
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_REQUEST_SIZE,
        SQLALCHEMY_DATABASE_URI="sqlite:///" + DATABASE_PATH.as_posix(),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SECRET_KEY=os.environ.get("MALGUARD_SECRET_KEY") or secrets.token_hex(32),
        ACCESS_TOKEN=os.environ.get("MALGUARD_ACCESS_TOKEN", ""),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")
    if test_config:
        app.config.update(test_config)
    db.init_app(app)
    # Local single-user tool: bound concurrent analysis per serving process.
    gate = threading.BoundedSemaphore(1)
    run_analysis = analyzer or analyze_in_subprocess
    if not test_config or not app.config.get("TESTING"):
        DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with app.app_context():
        db.create_all()

    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return session["csrf_token"]
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def protect_request():
        if app.config["ACCESS_TOKEN"] and request.endpoint not in {"login", "health", "static"}:
            if not session.get("authenticated"):
                return redirect(url_for("login"))
        if request.method == "POST":
            provided = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not expected or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
                return render_template("error.html", message="Phiên biểu mẫu hết hạn. Hãy tải lại trang."), 400

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not app.config["ACCESS_TOKEN"]:
            return redirect(url_for("index"))
        if request.method == "POST":
            if hmac.compare_digest(request.form.get("token", "").encode("utf-8"), app.config["ACCESS_TOKEN"].encode("utf-8")):
                session.clear()
                session["authenticated"] = True
                return redirect(url_for("index"))
            return render_template("login.html", error="Mã truy cập không đúng."), 401
        return render_template("login.html", error=None)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/health")
    def health():
        # Liveness only; scripts/doctor.py performs model + worker readiness checks.
        return jsonify(status="alive", version=APP_VERSION)

    @app.route("/")
    def index():
        records = AnalysisRecord.query.order_by(AnalysisRecord.id.desc()).limit(20).all()
        return render_template(
            "index.html", records=records, total=AnalysisRecord.query.count(),
            high_risk=AnalysisRecord.query.filter_by(classification="High Risk").count(),
            protected=bool(app.config["ACCESS_TOKEN"]))

    @app.route("/scan", methods=["POST"])
    def scan():
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return render_template("error.html", message="Bạn chưa chọn file."), 400
        name = secure_filename(uploaded.filename)[:255] or "uploaded_file"
        suffix = Path(name).suffix.lower()
        if suffix not in {".exe", ".dll"}:
            return render_template("error.html", message="Chỉ hỗ trợ file EXE và DLL có định dạng PE hợp lệ."), 400
        if not gate.acquire(blocking=False):
            return render_template("error.html", message="Hệ thống đang phân tích một file khác. Vui lòng thử lại."), 429
        try:
            with tempfile.TemporaryDirectory(prefix="malguard_upload_") as directory:
                path = Path(directory) / ("sample" + suffix)
                uploaded.save(path)
                result = run_analysis(path, explain=True)
                result["metadata"]["file_name"] = name
            record = AnalysisRecord(
                file_name=name, sha256=result["metadata"]["sha256"],
                # Existing SQLite schema requires a number; UI uses result.risk_score.
                risk_score=result["risk_score"] if result["risk_score"] is not None else 0.0,
                classification=result["classification"], result=result)
            db.session.add(record)
            db.session.commit()
            return redirect(url_for("analysis_result", record_id=record.id))
        except InputFileAccessError as exc:
            db.session.rollback()
            app.logger.warning("Sample access failed: %s", exc)
            return render_template("error.html", message=exc.user_message), exc.status_code
        except (ValueError, FileNotFoundError) as exc:
            db.session.rollback()
            return render_template("error.html", message=str(exc)), 400
        except TimeoutError:
            db.session.rollback()
            return render_template("error.html", message="Phân tích quá thời gian cho phép."), 504
        except AnalysisUnavailable:
            db.session.rollback()
            app.logger.exception("Analysis worker unavailable")
            return render_template("error.html", message="Bộ phân tích chưa sẵn sàng. Chạy scripts/doctor.py để kiểm tra."), 503
        except OSError as exc:
            db.session.rollback()
            access_error = InputFileAccessError.from_os_error("upload_or_temporary_file", exc)
            app.logger.warning("Sample access failed: %s", access_error)
            return render_template("error.html", message=access_error.user_message), access_error.status_code
        except Exception:
            db.session.rollback()
            app.logger.exception("Analysis failed")
            return render_template("error.html", message="Có lỗi nội bộ khi phân tích hoặc lưu kết quả."), 500
        finally:
            gate.release()

    @app.route("/result/<int:record_id>")
    def analysis_result(record_id):
        record = db.get_or_404(AnalysisRecord, record_id)
        return render_template("result.html", record=record, result=record.result)

    @app.route("/report/<int:record_id>")
    def report(record_id):
        record = db.get_or_404(AnalysisRecord, record_id)
        response = jsonify(record.result)
        response.headers["Content-Disposition"] = 'attachment; filename="report_{}.json"'.format(record_id)
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(error):
        return render_template("error.html", message="File hoặc yêu cầu tải lên vượt giới hạn; file tối đa 20 MiB."), 413

    @app.errorhandler(404)
    def missing(error):
        return render_template("error.html", message="Không tìm thấy trang hoặc báo cáo."), 404

    return app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
