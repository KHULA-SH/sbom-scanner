"""Drift detection: compare two scans of the same project over time."""

from src import db


def compare_scans(old_scan_id, new_scan_id):
    """Return a structured diff between two scans.

    Categories:
    - added_components: dependency present now, absent before
    - removed_components: dependency gone
    - version_changes: same package, different version
    - new_vulns: CVE present now, absent before
    - resolved_vulns: CVE gone
    - severity_changes: same CVE, different severity
    """

    old_comps = {
        c["package_name"]: c
        for c in db.get_scan_components(old_scan_id)
    }

    new_comps = {
        c["package_name"]: c
        for c in db.get_scan_components(new_scan_id)
    }

    old_vulns = {
        (f["package_name"], f["cve_id"]): f
        for f in db.get_scan_findings(old_scan_id)
    }

    new_vulns = {
        (f["package_name"], f["cve_id"]): f
        for f in db.get_scan_findings(new_scan_id)
    }

    added = [
        new_comps[n]
        for n in new_comps.keys() - old_comps.keys()
    ]

    removed = [
        old_comps[n]
        for n in old_comps.keys() - new_comps.keys()
    ]

    version_changes = []

    for name in old_comps.keys() & new_comps.keys():

        if old_comps[name]["version"] != new_comps[name]["version"]:

            version_changes.append({
                "package_name": name,
                "old_version": old_comps[name]["version"],
                "new_version": new_comps[name]["version"],
            })

    new_v = [
        new_vulns[k]
        for k in new_vulns.keys() - old_vulns.keys()
    ]

    resolved = [
        old_vulns[k]
        for k in old_vulns.keys() - new_vulns.keys()
    ]

    severity_changes = []

    for key in old_vulns.keys() & new_vulns.keys():

        if old_vulns[key]["severity"] != new_vulns[key]["severity"]:

            severity_changes.append({
                "package_name": key[0],
                "cve_id": key[1],
                "old_severity": old_vulns[key]["severity"],
                "new_severity": new_vulns[key]["severity"],
            })

    return {
        "old_scan_id": old_scan_id,
        "new_scan_id": new_scan_id,
        "added_components": added,
        "removed_components": removed,
        "version_changes": version_changes,
        "new_vulns": sorted(
            new_v,
            key=lambda v: v["risk_score"] or 0,
            reverse=True,
        ),
        "resolved_vulns": resolved,
        "severity_changes": severity_changes,
    }


def summarize_drift(diff):
    """One-line human summary, used by the CLI and CI gate."""

    return (
        f"+{len(diff['added_components'])} deps, "
        f"-{len(diff['removed_components'])} deps, "
        f"{len(diff['version_changes'])} version changes, "
        f"+{len(diff['new_vulns'])} new vulns, "
        f"-{len(diff['resolved_vulns'])} resolved"
    )


def latest_two_scans(project_name):
    """Return (previous_scan_id, latest_scan_id) or (None, None)."""

    scans = db.list_scans(project_name)

    if len(scans) < 2:
        return None, None

    return scans[1]["scan_id"], scans[0]["scan_id"]