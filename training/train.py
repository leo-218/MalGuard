import json
import argparse

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from xgboost import XGBClassifier

from config import (
    DATASET_PATH,
    MODEL_PATH,
    EVALUATION_PATH,
    RANDOM_STATE
)

from training.schema import FEATURE_NAMES


def evaluate(model, X, y):
    """Đánh giá khả năng phân loại của model."""

    predictions = model.predict(X)

    return {
        "accuracy": float(
            accuracy_score(y, predictions)
        ),
        "precision": float(
            precision_score(y, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(y, predictions, zero_division=0)
        ),
        "f1": float(
            f1_score(y, predictions, zero_division=0)
        ),
        "confusion_matrix": confusion_matrix(
            y, predictions, labels=[0, 1]
        ).tolist()
    }


def train(demo=True):

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Đọc dataset
    df = pd.read_csv(DATASET_PATH)

    # Loại bỏ những dòng trùng lặp hoàn toàn
    df = df.drop_duplicates()

    # Kiểm tra nhãn
    if not df["label"].isin([0, 1]).all():
        raise ValueError("Invalid labels")

    # X: Các đặc trưng
    # y: Nhãn phân loại
    X = df[FEATURE_NAMES].apply(pd.to_numeric)
    y = df["label"].astype(int)

    if not np.isfinite(X.to_numpy()).all():
        raise ValueError("Dataset contains invalid values")

    # Chia 70% training và 30% dữ liệu còn lại
    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=0.3,
        random_state=RANDOM_STATE,
        stratify=y
    )

    # Chia 30% thành validation và testing
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.5,
        random_state=RANDOM_STATE,
        stratify=y_temp
    )

    # Khởi tạo ba thuật toán
    models = {
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12,
            random_state=RANDOM_STATE
        ),

        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            random_state=RANDOM_STATE,
            n_jobs=-1
        ),

        "XGBoost": XGBClassifier(
            n_estimators=100,
            max_depth=5,
            learning_rate=0.1,
            eval_metric="logloss",
            random_state=RANDOM_STATE
        )
    }

    results = {}

    best_model = None
    best_name = None
    best_score = -1

    for name, model in models.items():

        print(f"\nTraining {name}...")

        # Model học từ tập training
        model.fit(X_train, y_train)

        # Chọn model dựa trên validation
        metrics = evaluate(model, X_val, y_val)

        results[name] = metrics

        print(json.dumps(metrics, indent=4))

        if metrics["f1"] > best_score:
            best_score = metrics["f1"]
            best_model = model
            best_name = name

    # Chỉ đánh giá model được chọn trên test set
    test_metrics = evaluate(
        best_model, X_test, y_test
    )

    # Lưu model và thông tin schema
    artifact = {
        "model": best_model,
        "model_name": best_name,
        "feature_names": FEATURE_NAMES,
        "demo": demo
    }

    joblib.dump(artifact, MODEL_PATH)

    report = {
        "dataset_type": "synthetic" if demo else "user_supplied",
        "validation_results": results,
        "best_model": best_name,
        "test_metrics": test_metrics
    }

    EVALUATION_PATH.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\nBest model:", best_name)
    print("Test metrics:", test_metrics)
    print("Model saved:", MODEL_PATH)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    kind = parser.add_mutually_exclusive_group()
    kind.add_argument(
        "--demo",
        action="store_true",
        help="Mark the model as trained on synthetic data"
    )

    kind.add_argument("--real-data", action="store_true", help="Explicitly assert the CSV contains real labelled samples")

    args = parser.parse_args()

    train(demo=not args.real_data)
