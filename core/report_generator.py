import json
from datetime import datetime, timezone
from uuid import uuid4

from config import REPORTS_DIR


def generate_report(result):

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Tạo tên báo cáo không bị trùng
    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    report_id = uuid4().hex[:8]

    report_path = REPORTS_DIR / (
        f"report_{timestamp}_{report_id}.json"
    )

    # Lưu kết quả dưới dạng JSON
    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    return report_path
