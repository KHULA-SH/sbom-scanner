"""Unit tests for the risk-scoring engine."""

import sys
import os

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(__file__),
        "..",
    ),
)

from src.score import (
    calculate_risk_score,
    severity_band,
)


def test_critical_direct_dependency():
    """Maximum severity + high exploitation + direct dependency."""

    score = calculate_risk_score(
        cvss_score=10.0,
        epss_score=0.97,
        is_direct=True,
    )

    assert score >= 80.0
    assert severity_band(score) == "Critical"


def test_low_severity_transitive():
    """Low severity + almost no exploitation + transitive."""

    score = calculate_risk_score(
        cvss_score=2.0,
        epss_score=0.0001,
        is_direct=False,
    )

    assert score < 30.0
    assert severity_band(score) == "Low"


def test_epss_changes_ranking():
    """
    Two vulnerabilities with the same CVSS
    should receive different scores when EPSS differs.
    """

    quiet = calculate_risk_score(
        7.5,
        0.0005,
        True,
    )

    active = calculate_risk_score(
        7.5,
        0.90,
        True,
    )

    assert active > quiet
    assert active - quiet > 25.0


def test_direct_ranks_above_transitive():

    direct = calculate_risk_score(
        7.0,
        0.1,
        is_direct=True,
    )

    transitive = calculate_risk_score(
        7.0,
        0.1,
        is_direct=False,
    )

    assert direct > transitive


def test_missing_data_does_not_crash():

    score = calculate_risk_score(
        None,
        None,
        True,
    )

    assert 0.0 <= score <= 100.0


def test_out_of_range_inputs_are_clamped():

    assert calculate_risk_score(
        99.0,
        5.0,
        True,
    ) <= 100.0

    assert calculate_risk_score(
        -3.0,
        -1.0,
        False,
    ) >= 0.0


def test_band_boundaries():

    assert severity_band(80.0) == "Critical"
    assert severity_band(79.9) == "High"

    assert severity_band(60.0) == "High"
    assert severity_band(59.9) == "Medium"

    assert severity_band(30.0) == "Medium"
    assert severity_band(29.9) == "Low"