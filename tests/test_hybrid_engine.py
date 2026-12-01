import pytest

from core.hybrid_engine import (
    calculate_yara_score,
    calculate_risk_score,
    classify_risk
)


def test_no_yara_match():

    assert calculate_yara_score([]) == 0


def test_ml_score_not_reduced():

    assert calculate_risk_score(
        0.0, 0.95
    ) == pytest.approx(95.0)


def test_yara_score_not_reduced():

    assert calculate_risk_score(
        0.9, 0.0
    ) == pytest.approx(90.0)


def test_combined_evidence():

    assert calculate_risk_score(
        0.5, 0.8
    ) == pytest.approx(90.0)


def test_ignore_test_rule():

    matches = [{
        "severity": "critical",
        "confidence": "high",
        "test_only": True
    }]

    assert calculate_yara_score(matches) == 0


def test_low_confidence_rule():

    matches = [{
        "severity": "high",
        "confidence": "low"
    }]

    assert calculate_yara_score(
        matches
    ) == pytest.approx(0.32)


def test_model_threshold():

    result = classify_risk(
        score=65,
        ml_score=0.65,
        threshold=0.6
    )

    assert result == "High Risk"


def test_invalid_score():

    with pytest.raises(ValueError):

        calculate_risk_score(1.5, 0.5)