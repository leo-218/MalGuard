from core.hybrid_engine import (
    calculate_yara_score,
    classify_risk
)


def test_no_yara_match():

    assert calculate_yara_score([]) == 0.0


def test_high_severity():

    matches = [
        {"severity": "high"}
    ]

    assert calculate_yara_score(matches) == 0.8


def test_multiple_rules():

    matches = [
        {"severity": "low"},
        {"severity": "medium"},
        {"severity": "high"}
    ]

    assert calculate_yara_score(matches) == 0.8


def test_ignore_test_rule():

    matches = [
        {
            "severity": "critical",
            "test_only": True
        }
    ]

    assert calculate_yara_score(matches) == 0.0


def test_low_risk():

    assert classify_risk(20) == "Low Risk"


def test_medium_risk():

    assert classify_risk(50) == "Needs Review"


def test_high_risk():

    assert classify_risk(90) == "High Risk"