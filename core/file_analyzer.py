import hashlib
from pathlib import Path

import pefile

from config import MAX_FILE_SIZE


def validate_file(file_path):
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError("File does not exist")

    size = path.stat().st_size

    if size == 0:
        raise ValueError("File is empty")

    if size > MAX_FILE_SIZE:
        raise ValueError("File exceeds size limit")

    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.close()

    except pefile.PEFormatError as error:
        raise ValueError("Invalid PE file") from error

    return path


def calculate_hashes(file_path):
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(8192)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha256": sha256.hexdigest()
    }


def analyze_file(file_path):
    path = validate_file(file_path)

    hashes = calculate_hashes(path)

    return {
        "file_name": path.name,
        "file_size": path.stat().st_size,
        "extension": path.suffix.lower(),
        "md5": hashes["md5"],
        "sha256": hashes["sha256"]
    }