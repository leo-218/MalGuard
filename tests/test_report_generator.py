import json

from core.report_generator import generate_report


def test_generate_report(tmp_path, monkeypatch):

    monkeypatch.setattr(
        "core.report_generator.REPORTS_DIR",
        tmp_path
    )

    result = {
        "risk_score": 50,
        "classification": "Needs Review"
    }

    report = generate_report(result)

    assert report.exists()

    saved_data = json.loads(
        report.read_text(encoding="utf-8")
    )

    assert saved_data == result