import numpy as np
import pandas as pd

from config import DATASET_PATH, RANDOM_STATE
from training.schema import FEATURE_NAMES


def generate_dataset(n_samples=5000):
    """
    Tạo dữ liệu tổng hợp để kiểm tra pipeline ML.

    Đây KHÔNG phải dataset malware thực tế.
    """

    rng = np.random.default_rng(RANDOM_STATE)

    rows = []

    for i in range(n_samples):

        # 0: Benign giả lập
        # 1: Malware giả lập
        label = i % 2

        file_size = int(rng.integers(20000, 5000000))

        # Tạo hai nhóm dữ liệu có phân bố khác nhau.
        # Các phân bố này chỉ phục vụ kiểm thử.
        entropy = float(np.clip(
            rng.normal(5.5 + label * 1.0, 0.9),
            0, 8
        ))

        sections = int(rng.integers(2, 12))

        dlls = int(rng.integers(1, 20))

        imports = int(rng.integers(dlls, 300))

        mean_entropy = float(np.clip(
            rng.normal(4.8 + label * 0.8, 1.0),
            0, 8
        ))

        max_entropy = min(
            8.0,
            mean_entropy + rng.uniform(0, 2)
        )

        wx_sections = int(
            rng.binomial(
                min(sections, 3),
                0.1 + label * 0.2
            )
        )

        row = {
            "file_size": file_size,
            "file_entropy": entropy,
            "number_of_sections": sections,
            "number_of_dlls": dlls,
            "number_of_imports": imports,
            "entry_point": int(rng.integers(4096, 100000)),
            "size_of_code": int(file_size * 0.4),
            "size_of_image": file_size + 4096,
            "mean_section_entropy": mean_entropy,
            "max_section_entropy": max_entropy,
            "writable_executable_sections": wx_sections,
            "is_dll": int(rng.integers(0, 2)),
            "label": label
        }

        rows.append(row)

    df = pd.DataFrame(
        rows,
        columns=FEATURE_NAMES + ["label"]
    )

    # Xáo trộn thứ tự các dòng
    df = df.sample(
        frac=1,
        random_state=RANDOM_STATE
    ).reset_index(drop=True)

    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(DATASET_PATH, index=False)

    print("Dataset created:", DATASET_PATH)
    print("Shape:", df.shape)
    print(df["label"].value_counts())


if __name__ == "__main__":
    generate_dataset()
