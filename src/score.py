"""EPSS enrichment and custom risk-scoring engine."""

import requests
import math


# ============================================================
# EPSS API
# ============================================================

EPSS_URL = "https://api.first.org/data/v1/epss"


# ============================================================
# Risk model weights
# ============================================================

W_CVSS = 0.50
W_EPSS = 0.35
W_DEPTH = 0.15


# ============================================================
# Reachability heuristic
# ============================================================

DEPTH_DIRECT = 100.0
DEPTH_TRANSITIVE = 40.0


# ============================================================
# Conservative upper bounds when data is missing; raw scores remain NULL.
# ============================================================

DEFAULT_CVSS = 10.0
DEFAULT_EPSS = 1.0


# ============================================================
# Risk bands
# ============================================================

BANDS = [
    (80.0, "Critical"),
    (60.0, "High"),
    (30.0, "Medium"),
    (0.0, "Low"),
]


# ============================================================
# EPSS
# ============================================================

def fetch_epss_scores(cve_ids, batch_size=80):
    """
    Fetch EPSS probabilities for many CVEs.

    Returns:
        {
            "CVE-2024-1234": 0.82,
            "CVE-2023-5678": 0.14,
        }
    """

    scores = {}

    # Only real CVE identifiers can be queried here.
    real_cves = sorted({cve for cve in cve_ids if cve and cve.startswith("CVE-")})

    for i in range(0, len(real_cves), batch_size):

        batch = real_cves[i:i + batch_size]

        try:
            response = requests.get(
                EPSS_URL,
                params={
                    "cve": ",".join(batch),
                    "limit": batch_size,
                },
                timeout=20,
            )

            response.raise_for_status()

            data = response.json()

            for item in data.get("data", []):
                value = float(item["epss"])
                if math.isfinite(value) and 0 <= value <= 1:
                    scores[item["cve"]] = value

        except (
            requests.RequestException,
            ValueError,
            KeyError,
        ) as exc:

            print(f"  [epss] batch failed: {exc}")
            continue

    print(
        f"[epss] retrieved "
        f"{len(scores)}/{len(real_cves)} scores"
    )

    return scores


# ============================================================
# Risk calculation
# ============================================================

def calculate_risk_score(
    cvss_score,
    epss_score,
    is_direct,
):
    """
    Calculate a 0-100 risk score.

    Formula:

        risk =
            (CVSS_norm * 0.50)
            +
            (EPSS_norm * 0.35)
            +
            (depth * 0.15)
    """

    # --------------------------------------------------------
    # Handle missing values
    # --------------------------------------------------------

    cvss = (
        DEFAULT_CVSS
        if cvss_score is None
        else float(cvss_score)
    )

    epss = (
        DEFAULT_EPSS
        if epss_score is None
        else float(epss_score)
    )

    # --------------------------------------------------------
    # Clamp values to valid ranges
    # --------------------------------------------------------

    cvss = max(0.0, min(10.0, cvss))
    epss = max(0.0, min(1.0, epss))

    # --------------------------------------------------------
    # Normalize to 0-100
    # --------------------------------------------------------

    cvss_norm = cvss * 10.0
    epss_norm = epss * 100.0

    # --------------------------------------------------------
    # Reachability heuristic
    # --------------------------------------------------------

    depth = (
        DEPTH_DIRECT
        if is_direct
        else DEPTH_TRANSITIVE
    )

    # --------------------------------------------------------
    # Final score
    # --------------------------------------------------------

    risk = (
        (cvss_norm * W_CVSS)
        + (epss_norm * W_EPSS)
        + (depth * W_DEPTH)
    )

    return round(
        min(100.0, risk),
        2,
    )


# ============================================================
# Severity band
# ============================================================

def severity_band(risk_score):
    """
    Convert a numerical risk score into a severity band.
    """

    for threshold, label in BANDS:

        if risk_score >= threshold:
            return label

    return "Low"


# ============================================================
# Score all findings
# ============================================================

def score_findings(
    findings_by_component,
    components,
):
    """
    Add EPSS, risk score and severity to vulnerabilities.

    findings_by_component:
        List parallel to components.

    Example:

        components[0]
            ↓
        findings_by_component[0]

    The vulnerability dictionaries are modified in place.
    """

    # --------------------------------------------------------
    # Collect all CVEs
    # --------------------------------------------------------

    all_cves = [
        vuln["cve_id"]
        for findings in findings_by_component
        for vuln in findings
    ]

    # --------------------------------------------------------
    # Query EPSS once in batches
    # --------------------------------------------------------

    epss_map = fetch_epss_scores(all_cves)

    # --------------------------------------------------------
    # Score every vulnerability
    # --------------------------------------------------------

    for component, findings in zip(
        components,
        findings_by_component,
    ):

        for vuln in findings:

            cve_id = vuln["cve_id"]

            # EPSS
            vuln["epss_score"] = epss_map.get(cve_id)

            # Risk
            vuln["risk_score"] = calculate_risk_score(
                vuln.get("cvss_score"),
                vuln["epss_score"],
                component.get("is_direct", True),
            )

            # Severity
            vuln["severity"] = severity_band(
                vuln["risk_score"]
            )

    return findings_by_component