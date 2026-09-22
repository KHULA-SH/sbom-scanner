"""VEX (Vulnerability Exploitability eXchange) document generation.

VEX states, per vulnerability, whether the product is actually
affected.

This MVP uses version information from the vulnerability database:
- affected: installed version is before the fixed version
- fixed: installed version is at or above the fixed version
- under_investigation: status cannot be determined

Real code-level reachability analysis is outside this MVP.
"""

import json
import os
import uuid
from datetime import datetime, timezone


def _version_tuple(version):
    """Convert '2.10.1' to (2, 10, 1) for comparison.

    Non-numeric parts such as rc1/beta are simplified.
    Full PEP 440 / SemVer comparison is outside this MVP's scope.
    """

    parts = []

    for chunk in str(version).replace("-", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())

        if digits:
            parts.append(int(digits))

    return tuple(parts) if parts else (0,)


def determine_vex_status(installed_version, fix_version):
    """Decide the VEX status for one vulnerability finding."""

    if not fix_version:
        return "under_investigation"

    try:
        if _version_tuple(installed_version) >= _version_tuple(fix_version):
            return "fixed"

        return "affected"

    except Exception:
        return "under_investigation"


def build_vex_document(findings, project_name):
    """Build a CycloneDX-style VEX document from scan findings."""

    statements = []

    for f in findings:

        status = f.get("vex_status") or determine_vex_status(
            f.get("version"),
            f.get("fix_version")
        )

        statements.append({
            "bom-ref": f"vuln-{f.get('cve_id')}-{f.get('package_name')}",

            "id": f.get("cve_id"),

            "source": {
                "name": "OSV.dev",
                "url": "https://osv.dev"
            },

            "ratings": [
                {
                    "score": f.get("cvss_score"),
                    "severity": (f.get("severity") or "unknown").lower(),
                    "method": "CVSSv31",
                }
            ],

            "description": f.get("summary"),

            "affects": [
                {
                    "ref": (
                        f"pkg:{(f.get('ecosystem') or '').lower()}/"
                        f"{f.get('package_name')}@{f.get('version')}"
                    )
                }
            ],

            "analysis": {
                "state": status,
                "detail": _justification(status, f),
            },
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,

        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),

            "component": {
                "type": "application",
                "name": project_name,
            },

            "tools": [
                {
                    "name": "sbom-scanner",
                    "version": "1.0.0",
                }
            ],
        },

        "vulnerabilities": statements,
    }


def _justification(status, finding):

    if status == "fixed":
        return (
            f"Installed version {finding.get('version')} is at or above "
            f"the fixed version {finding.get('fix_version')}."
        )

    if status == "affected":
        return (
            f"Installed version {finding.get('version')} precedes the "
            f"fixed version {finding.get('fix_version')}. Upgrade advised."
        )

    return "No fixed version published; requires manual analysis."


def write_vex(document, out_path):

    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2)

    return out_path