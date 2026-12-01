import json
import sys

if sys.version_info[:2] != (3, 7):
    raise RuntimeError("Use .venv-ember Python 3.7: scripts/run.ps1 train")

import joblib
import lief
import numpy as np

from lightgbm import LGBMClassifier

from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    roc_curve,
    confusion_matrix,
    average_precision_score,
    precision_recall_curve
)

from config import (
    EMBER_DIR,
    EMBER_MODEL_PATH,
    EMBER_EVALUATION_PATH,
    MODELS_DIR,
    EMBER_FEATURE_DIM,
    EMBER_FEATURE_VERSION,
    MAX_TRAIN_SAMPLES,
    MAX_TEST_SAMPLES,
    TARGET_FPR,
    RANDOM_STATE
)

from training.prepare_ember import load_features


def choose_threshold(y_true, probabilities):

    """
    Chọn threshold có Recall cao nhất
    nhưng vẫn đáp ứng giới hạn FPR.
    """

    fpr, tpr, thresholds = roc_curve(
        y_true,
        probabilities
    )

    valid_indices = np.where(
        (fpr <= TARGET_FPR)
        & np.isfinite(thresholds)
        & (thresholds >= 0)
        & (thresholds <= 1)
    )[0]

    if len(valid_indices) == 0:
        raise ValueError(
            "No threshold satisfies target FPR"
        )

    best_index = valid_indices[
        np.argmax(tpr[valid_indices])
    ]

    return float(thresholds[best_index])


def evaluate(y_true, probabilities, threshold):

    predictions = (
        probabilities >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(
            accuracy_score(y_true, predictions)
        ),

        "precision": float(
            precision_score(
                y_true, predictions,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y_true, predictions,
                zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y_true, predictions,
                zero_division=0
            )
        ),

        "roc_auc": float(
            roc_auc_score(y_true, probabilities)
        ),

        "pr_auc_average_precision": float(average_precision_score(y_true, probabilities)),
        "sample_count": int(len(y_true)),

        "false_positive_rate": float(
            fp / max(fp + tn, 1)
        ),

        "false_negative_rate": float(
            fn / max(fn + tp, 1)
        ),

        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)]
        ]
    }


def train():

    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_files = sorted(
        EMBER_DIR.glob("train_features_*.jsonl")
    )

    test_file = EMBER_DIR / "test_features.jsonl"

    if not train_files or not test_file.is_file():

        raise FileNotFoundError(
            "EMBER dataset not found"
        )

    # Đọc tập training chính thức.
    X, y, train_hashes = load_features(
        train_files,
        MAX_TRAIN_SAMPLES
    )

    # Chỉ chia validation từ tập training.
    # Không dùng test để điều chỉnh model.
    X_train, X_val, y_train, y_val = (
        train_test_split(
            X,
            y,
            test_size=0.2,
            stratify=y,
            random_state=RANDOM_STATE
        )
    )

    model = LGBMClassifier(
        objective="binary",
        n_estimators=400,
        learning_rate=0.05,
        num_leaves=63,
        max_depth=-1,
        subsample=0.8,
        subsample_freq=1,
        colsample_bytree=0.8,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("Training LightGBM...")

    model.fit(
        X_train,
        y_train
    )

    # Lựa chọn threshold bằng validation set.
    val_probabilities = model.predict_proba(
        X_val
    )[:, 1]

    threshold = choose_threshold(
        y_val,
        val_probabilities
    )

    validation_metrics = evaluate(
        y_val,
        val_probabilities,
        threshold
    )

    train_count, validation_count = len(y_train), len(y_val)
    train_classes = {str(label): int((y_train == label).sum()) for label in (0, 1)}

    print("Selected threshold:", threshold)

    # Giải phóng dữ liệu training trước khi load test.
    del X, y, X_train, X_val, y_train, y_val

    # Tập test chính thức, loại hash xuất hiện
    # trong tập training.
    X_test, y_test, _ = load_features(
        [test_file],
        MAX_TEST_SAMPLES,
        excluded_hashes=train_hashes
    )

    test_probabilities = model.predict_proba(
        X_test
    )[:, 1]

    test_metrics = evaluate(
        y_test,
        test_probabilities,
        threshold
    )

    # Lưu model cùng thông tin schema.
    artifact = {
        "model": model,
        "model_name": "LightGBM",
        "dataset": "EMBER 2018",
        "feature_version": EMBER_FEATURE_VERSION,
        "feature_dim": EMBER_FEATURE_DIM,
        "threshold": threshold,
        "lief_version": lief.__version__,
        "demo": False
    }

    joblib.dump(
        artifact,
        EMBER_MODEL_PATH
    )

    from scripts.export_model import export_native
    native_metadata = export_native(artifact, MODELS_DIR)
    test_fpr, test_tpr, _ = roc_curve(y_test, test_probabilities)
    test_precision, test_recall, _ = precision_recall_curve(y_test, test_probabilities)

    report = {
        "dataset": "EMBER 2018",
        "threshold": threshold,
        "target_fpr": TARGET_FPR,
        "scope": "ML only; Hybrid requires a separate labelled PE corpus",
        "random_state": RANDOM_STATE,
        "sample_counts": {"train": train_count, "validation": validation_count, "test": len(y_test)},
        "training_class_counts": train_classes,
        "deduplication": "SHA-256; official test excludes all hashes observed in official train",
        "model_sha256": native_metadata["model_sha256"],
        "extractor": native_metadata["extractor"],
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "test_curves": {
            "roc": {"fpr": test_fpr.tolist(), "tpr": test_tpr.tolist()},
            "precision_recall": {"precision": test_precision.tolist(), "recall": test_recall.tolist()}}
    }

    EMBER_EVALUATION_PATH.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print(
        json.dumps(report, indent=4)
    )

    print("Model saved:", EMBER_MODEL_PATH)


if __name__ == "__main__":
    train()
