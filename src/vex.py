"""Conservative CycloneDX VEX output for version-based SCA findings."""
import json
import os
import uuid
from datetime import datetime, timezone

from src.sbom_gen import component


def determine_vex_status(installed_version, fix_version):
    """An OSV match is version evidence, not proof of product exploitability."""
    return "under_investigation"


def build_vex_document(findings, project_name, components=None):
    statements = []
    component_refs = {}
    for c in components or []:
        component_refs[c["purl"]] = c
    for f in findings:
        ref = f.get("purl") or component(
            f["package_name"], f["version"], f["ecosystem"]
        )["purl"]
        component_refs.setdefault(ref, {"purl": ref, "name": f["package_name"],
                                        "version": f["version"]})
        statement = {
            "bom-ref": "vuln-" + str(uuid.uuid4()),
            "id": f["cve_id"],
            "description": f.get("summary") or "",
            "affects": [{"ref": ref}],
            "analysis": {"state": "in_triage",
                         "detail": _justification("under_investigation", f)},
        }
        # Risk bands are not CVSS severity. Preserve numeric CVSS only when known.
        if f.get("cvss_score") is not None:
            vector = f.get("cvss_vector") or ""
            method = ("CVSSv4" if vector.startswith("CVSS:4") else
                      "CVSSv31" if vector.startswith("CVSS:3.1") else
                      "CVSSv3" if vector.startswith("CVSS:3.0") else
                      "CVSSv2" if vector.startswith("AV:") else None)
            rating = {"score": f["cvss_score"]}
            if method:
                rating.update(method=method, vector=vector)
            statement["ratings"] = [rating]
        statements.append(statement)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {"type": "application", "name": project_name},
            "tools": [{"name": "sbom-scanner", "version": "1.0.0"}],
        },
        "components": [{"type": "library", "bom-ref": ref, "purl": ref,
                        "name": c["name"], "version": c["version"]}
                       for ref, c in component_refs.items()],
        "vulnerabilities": statements,
    }


def _justification(status, finding):
    detail = "OSV reported this package version as affected; product-level exploitability has not been established."
    if finding.get("fix_version"):
        detail += f" Advisory lists {finding['fix_version']} as a candidate fix; verify compatibility and rescan."
    else:
        detail += " No unambiguous fixed version was identified."
    return detail


def write_vex(document, out_path):
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2)
    return out_path
