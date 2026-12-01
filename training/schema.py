# Danh sách feature phải giống nhau giữa quá trình huấn luyện và dự đoán.

FEATURE_NAMES = [
    "file_size",
    "file_entropy",
    "number_of_sections",
    "number_of_dlls",
    "number_of_imports",
    "entry_point",
    "size_of_code",
    "size_of_image",
    "mean_section_entropy",
    "max_section_entropy",
    "writable_executable_sections",
    "is_dll"
]

LABEL_NAME = "label"