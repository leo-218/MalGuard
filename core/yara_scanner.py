import yara

from pathlib import Path
from config import RULES_DIR, YARA_TIMEOUT


class YaraScanner:

    def __init__(self):

        # Đọc nội dung các file YARA Rules bằng Python.
        # Tránh lỗi đường dẫn Unicode trên Windows.
        rule_sources = {
            path.stem: path.read_text(encoding="utf-8-sig")
            for path in RULES_DIR.glob("*.yar")
        }

        # Kiểm tra thư mục có chứa YARA Rules không.
        if not rule_sources:
            raise ValueError("No YARA rules found")

        # Compile trực tiếp từ nội dung của các rules
        # thay vì truyền đường dẫn file.
        self.rules = yara.compile(
            sources=rule_sources
        )

    def scan(self, file_path):

        # Đọc dữ liệu nhị phân bằng Python.
        # Không thực thi file cần phân tích.
        data = Path(file_path).read_bytes()

        # Quét trực tiếp dữ liệu để tránh lỗi
        # đường dẫn Unicode của file đầu vào.
        matches = self.rules.match(
            data=data,
            timeout=YARA_TIMEOUT
        )

        results = []

        # Trích xuất thông tin của từng rule được match.
        for match in matches:
            results.append({
                "rule": match.rule,
                "namespace": match.namespace,
                "severity": match.meta.get(
                    "severity", "unknown"
                ),
                "description": match.meta.get(
                    "description", ""
                ),
                "test_only": match.meta.get(
                    "test_only", False
                )
            })

        return results