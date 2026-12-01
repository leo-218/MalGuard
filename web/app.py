import tempfile
from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    jsonify
)

from werkzeug.utils import secure_filename

from config import BASE_DIR, MAX_FILE_SIZE

from core.hybrid_engine import HybridEngine
from web.database import db, AnalysisRecord


app = Flask(__name__)

# Giới hạn kích thước HTTP request
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE

database_path = BASE_DIR / "malguard.db"

app.config["SQLALCHEMY_DATABASE_URI"] = (
    f"sqlite:///{database_path.as_posix()}"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

# Load model và YARA Rules một lần
engine = HybridEngine()

with app.app_context():
    db.create_all()


@app.route("/")
def index():

    records = AnalysisRecord.query.order_by(
        AnalysisRecord.id.desc()
    ).limit(20).all()

    total = AnalysisRecord.query.count()

    high_risk = AnalysisRecord.query.filter(
        AnalysisRecord.risk_score >= 75
    ).count()

    return render_template(
        "index.html",
        records=records,
        total=total,
        high_risk=high_risk,
        demo=engine.ml.demo
    )


@app.route("/scan", methods=["POST"])
def scan():

    uploaded_file = request.files.get("file")

    if not uploaded_file or not uploaded_file.filename:
        return "No file selected", 400

    original_name = secure_filename(
        uploaded_file.filename
    ) or "uploaded_file"

    suffix = Path(original_name).suffix.lower()

    if suffix not in {".exe", ".dll"}:
        return "Only EXE and DLL files are supported", 400

    try:

        # Thư mục tạm nằm ngoài web/static
        # và tự động được xóa sau khi phân tích.
        with tempfile.TemporaryDirectory(
            prefix="malguard_"
        ) as directory:

            file_path = Path(directory) / (
                "sample" + suffix
            )

            uploaded_file.save(file_path)

            # Chỉ phân tích tĩnh, không thực thi file
            result = engine.analyze(
                file_path,
                explain=True
            )

            result["metadata"]["file_name"] = original_name

        record = AnalysisRecord(
            file_name=original_name,
            sha256=result["metadata"]["sha256"],
            risk_score=result["risk_score"],
            classification=result["classification"],
            result=result
        )

        db.session.add(record)
        db.session.commit()

        return redirect(
            url_for(
                "analysis_result",
                record_id=record.id
            )
        )

    except Exception:

        db.session.rollback()

        app.logger.exception("Analysis failed")

        return "File analysis failed. Check server logs.", 400


@app.route("/result/<int:record_id>")
def analysis_result(record_id):

    record = db.get_or_404(
        AnalysisRecord,
        record_id
    )

    return render_template(
        "result.html",
        record=record,
        result=record.result
    )


@app.route("/report/<int:record_id>")
def report(record_id):

    record = db.get_or_404(
        AnalysisRecord,
        record_id
    )

    response = jsonify(record.result)

    response.headers["Content-Disposition"] = (
        f'attachment; filename="report_{record_id}.json"'
    )

    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)