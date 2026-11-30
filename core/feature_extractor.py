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

        return {
            "file_size": len(data),

            "file_entropy": calculate_entropy(data),

            "number_of_sections":
                pe.FILE_HEADER.NumberOfSections,

            "number_of_dlls": len(imports),

            "number_of_imports": imported_functions,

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

            "is_dll": int(pe.is_dll())
        }

    finally:
        pe.close()