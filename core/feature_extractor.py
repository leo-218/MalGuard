import math
from collections import Counter

import pefile

from core.file_analyzer import validate_file


def calculate_entropy(data):
    if not data:
        return 0.0

    counts = Counter(data)
    total = len(data)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )


def extract_features(file_path):
    path = validate_file(file_path)

    pe = pefile.PE(str(path))

    try:
        sections = pe.sections

        entropies = [
            section.get_entropy()
            for section in sections
        ]

        imports = getattr(
            pe, "DIRECTORY_ENTRY_IMPORT", []
        )

        imported_functions = sum(
            len(entry.imports)
            for entry in imports
        )

        writable_executable = sum(
            1 for section in sections
            if (
                section.Characteristics & 0x80000000
                and section.Characteristics & 0x20000000
            )
        )

        with open(path, "rb") as file:
            data = file.read()

        # Các thư viện DLL được import.
        imported_dll_names = [
            entry.dll.decode(
                "utf-8",
                errors="replace"
            )
            for entry in imports
        ]

        # Số lượng exported functions.
        export_directory = getattr(
            pe,
            "DIRECTORY_ENTRY_EXPORT",
            None
        )

        export_count = (
            len(export_directory.symbols)
            if export_directory else 0
        )

        # Lấy thông tin từng PE section.
        section_details = []

        for section in sections:

            section_details.append({
                "name": section.Name.rstrip(
                    b"\x00"
                ).decode(
                    "utf-8",
                    errors="replace"
                ),

                "virtual_size": int(
                    section.Misc_VirtualSize
                ),

                "raw_size": int(
                    section.SizeOfRawData
                ),

                "entropy": float(
                    section.get_entropy()
                ),

                "executable": bool(
                    section.Characteristics
                    & 0x20000000
                ),

                "writable": bool(
                    section.Characteristics
                    & 0x80000000
                )
            })

        # Kiểm tra sự hiện diện của security directory.
        # Không đồng nghĩa chữ ký số hợp lệ.
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY

        has_certificate = (
            len(directories) > 4
            and directories[4].Size > 0
        )

        # Kiểm tra dữ liệu overlay.
        overlay = pe.get_overlay()

        return {
            "file_size": len(data),

            "file_entropy": calculate_entropy(data),

            "number_of_sections":
                pe.FILE_HEADER.NumberOfSections,

            "number_of_dlls": len(imports),

            "number_of_imports": imported_functions,

            "number_of_exports": export_count,

            "entry_point":
                pe.OPTIONAL_HEADER.AddressOfEntryPoint,

            "size_of_code":
                pe.OPTIONAL_HEADER.SizeOfCode,

            "size_of_image":
                pe.OPTIONAL_HEADER.SizeOfImage,

            "mean_section_entropy":
                sum(entropies) / len(entropies)
                if entropies else 0.0,

            "max_section_entropy":
                max(entropies, default=0.0),

            "writable_executable_sections":
                writable_executable,

            "imported_dll_names": imported_dll_names,

            "section_details": section_details,

            "has_certificate_table": bool(has_certificate),

            "overlay_size": len(overlay) if overlay else 0,

            "compile_timestamp": int(pe.FILE_HEADER.TimeDateStamp),

            "machine_type": hex(pe.FILE_HEADER.Machine),

            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),

            "is_dll": int(pe.is_dll())
        }

    finally:
        pe.close()