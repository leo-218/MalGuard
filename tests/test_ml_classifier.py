import pytest
import numpy as np

from config import (
    EMBER_MODEL_PATH,
    EMBER_FEATURE_DIM
)

from core.ml_classifier import MLClassifier


@pytest.mark.skipif(
    not EMBER_MODEL_PATH.exists(),
    reason="Train EMBER model first"
)
def test_ml_prediction():

    classifier = MLClassifier()

    features = np.zeros(
        EMBER_FEATURE_DIM,
        dtype=np.float32
    )

    result = classifier.predict(features)

    assert 0 <= result["malware_score"] <= 1

    assert result["prediction"] in [0, 1]

    assert result["demo"] is False