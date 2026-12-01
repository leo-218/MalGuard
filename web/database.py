from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy


db = SQLAlchemy()


class AnalysisRecord(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    file_name = db.Column(
        db.String(255),
        nullable=False
    )

    sha256 = db.Column(
        db.String(64),
        nullable=False
    )

    risk_score = db.Column(
        db.Float,
        nullable=False
    )

    classification = db.Column(
        db.String(50),
        nullable=False
    )

    # Lưu toàn bộ kết quả phân tích dưới dạng JSON
    result = db.Column(
        db.JSON,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )