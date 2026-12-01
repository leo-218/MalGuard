import json

import numpy as np

from tqdm import tqdm

from vendor.ember_features import PEFeatureExtractor

from config import (
    EMBER_FEATURE_VERSION,
    EMBER_FEATURE_DIM,
    RANDOM_STATE
)


def load_features(files, max_samples, excluded_hashes=None):

    """
    Đọc đặc trưng đã trích xuất từ EMBER.

    Sử dụng reservoir sampling để chọn ngẫu nhiên
    từ toàn bộ dữ liệu mà không phải giữ tất cả
    các bản ghi JSON trong RAM.
    """

    if max_samples <= 0:
        raise ValueError("max_samples must be positive")

    extractor = PEFeatureExtractor(
        feature_version=EMBER_FEATURE_VERSION,
        print_feature_warning=False
    )

    rng = np.random.default_rng(RANDOM_STATE)

    excluded_hashes = excluded_hashes or set()

    seen_hashes = set()

    reservoir = []

    total = 0

    for path in files:

        print(f"Reading {path.name}")

        with open(path, encoding="utf-8") as file:

            for line in tqdm(file):

                raw = json.loads(line)

                label = raw.get("label")

                sha256 = raw.get("sha256")

                # Loại mẫu chưa có nhãn.
                if label not in (0, 1):
                    continue

                # Loại trùng lặp theo SHA-256.
                if (
                    not sha256
                    or sha256 in seen_hashes
                    or sha256 in excluded_hashes
                ):
                    continue

                seen_hashes.add(sha256)

                total += 1

                # Chọn mẫu ngẫu nhiên từ toàn bộ
                # tập dữ liệu thay vì chỉ lấy đầu file.
                if len(reservoir) < max_samples:
                    reservoir.append(raw)

                else:
                    index = int(
                        rng.integers(0, total)
                    )

                    if index < max_samples:
                        reservoir[index] = raw

    if not reservoir:
        raise ValueError("No labelled unique samples found")

    X = np.empty(
        (len(reservoir), EMBER_FEATURE_DIM),
        dtype=np.float32
    )

    y = np.empty(
        len(reservoir),
        dtype=np.int8
    )

    print("Vectorizing features...")

    for index, raw in enumerate(tqdm(reservoir)):

        vector = extractor.process_raw_features(raw)

        if vector.shape != (EMBER_FEATURE_DIM,):
            raise ValueError("Feature dimension mismatch")

        if not np.isfinite(vector).all():
            raise ValueError("Invalid feature data")

        X[index] = vector

        y[index] = raw["label"]

    return X, y, seen_hashes
