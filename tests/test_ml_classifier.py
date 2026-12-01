import pytest

from config import MODEL_PATH
from core.ml_classifier import MLClassifier
from training.schema import FEATURE_NAMES


@pytest.mark.skipif(
    not MODEL_PATH.exists(),
    reason="Train the model first"
)
def test_ml_prediction():

    classifier = MLClassifier()

    # Dữ liệu giả lập để kiểm tra interface
    features = {
        name: 0 for name in FEATURE_NAMES
    }

    result = classifier.predict(features)

    assert 0 <= result["malware_score"] <= 1

    assert result["prediction"] in [0, 1]

    assert "model_name" in result