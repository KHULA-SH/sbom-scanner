"""Compare complete scans without collapsing different dependency versions."""
from collections import defaultdict
from src import db


def _identity(c):
    return (c["ecosystem"], c["package_name"], c["version"])


def compare_scans(old_scan_id, new_scan_id):
    old_comps = {_identity(c): c for c in db.get_scan_components(old_scan_id)}
    new_comps = {_identity(c): c for c in db.get_scan_components(new_scan_id)}
    old_vulns = {(*_identity(f), f["cve_id"]): f for f in db.get_scan_findings(old_scan_id)}
    new_vulns = {(*_identity(f), f["cve_id"]): f for f in db.get_scan_findings(new_scan_id)}
    old_groups, new_groups = defaultdict(set), defaultdict(set)
    for eco, name, version in old_comps:
        old_groups[eco, name].add(version)
    for eco, name, version in new_comps:
        new_groups[eco, name].add(version)
    changes = []
    for key in sorted(old_groups.keys() & new_groups.keys()):
        if old_groups[key] != new_groups[key]:
            changes.append({"ecosystem": key[0], "package_name": key[1],
                            "old_version": ", ".join(sorted(old_groups[key])),
                            "new_version": ", ".join(sorted(new_groups[key]))})
    severity_changes = []
    for key in sorted(old_vulns.keys() & new_vulns.keys()):
        old, new = old_vulns[key], new_vulns[key]
        if old["severity"] != new["severity"]:
            severity_changes.append({"ecosystem": key[0], "package_name": key[1],
                                     "version": key[2], "cve_id": key[3],
                                     "old_severity": old["severity"], "new_severity": new["severity"]})
    return {
        "old_scan_id": old_scan_id, "new_scan_id": new_scan_id,
        "added_components": [new_comps[k] for k in sorted(new_comps.keys() - old_comps.keys())],
        "removed_components": [old_comps[k] for k in sorted(old_comps.keys() - new_comps.keys())],
        "version_changes": changes,
        "new_vulns": sorted((new_vulns[k] for k in sorted(new_vulns.keys() - old_vulns.keys())),
                            key=lambda v: v["risk_score"] or 0, reverse=True),
        # Not reported in a newer complete scan does not prove remediation.
        "resolved_vulns": [old_vulns[k] for k in sorted(old_vulns.keys() - new_vulns.keys())],
        "severity_changes": severity_changes,
    }


def summarize_drift(diff):
    return (f"+{len(diff['added_components'])} component versions, "
            f"-{len(diff['removed_components'])} component versions, "
            f"{len(diff['version_changes'])} version-set changes, "
            f"+{len(diff['new_vulns'])} newly reported findings, "
            f"-{len(diff['resolved_vulns'])} no longer reported")


def latest_two_scans(project_name, selected_scan_id=None):
    scans = [s for s in db.list_scans(project_name) if s.get("coverage") == "osv_complete"]
    if selected_scan_id is not None:
        scans = [s for s in scans if s["scan_id"] <= selected_scan_id]
    if len(scans) < 2:
        return None, None
    return scans[1]["scan_id"], scans[0]["scan_id"]
