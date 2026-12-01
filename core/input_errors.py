"""File access failures are not malware-analysis verdicts."""

class InputFileAccessError(RuntimeError):
    def __init__(self, operation, error_number=None, windows_error=None):
        self.operation = operation
        self.error_number = error_number
        self.windows_error = windows_error
        super().__init__("Input file unavailable during {} (errno={}, winerror={})".format(
            operation, error_number, windows_error))

    @classmethod
    def from_os_error(cls, operation, error):
        return cls(operation, getattr(error, "errno", None), getattr(error, "winerror", None))

    def as_payload(self):
        return {"ok": False, "kind": "file_access", "operation": self.operation,
                "errno": self.error_number, "winerror": self.windows_error,
                "message": str(self)}

    @property
    def status_code(self):
        return 507 if self.error_number == 28 or self.windows_error in (39, 112) else 422

    @property
    def user_message(self):
        if self.status_code == 507:
            detail = "Không đủ dung lượng để lưu file tạm."
        elif self.windows_error in (225, 226):
            detail = "Windows báo file chứa mã độc hoặc phần mềm không mong muốn và đã chặn truy cập."
        else:
            detail = ("Không thể truy cập file để phân tích. File có thể đã bị antivirus chặn/cách ly, "
                      "bị xóa hoặc không có quyền đọc/ghi.")
        return detail + " MalGuard chưa hoàn tất phân tích và không có kết luận rủi ro cho lượt này."
