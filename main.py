#!/usr/bin/env python3

"""SBOM & Dependency Vulnerability Scanner - command line interface.

Usage:
    python main.py scan samples/vulnerable-requirements.txt --project demo
    python main.py scan requirements.txt --project demo --fail-on Critical
    python main.py drift --project demo
    python main.py list
"""

import argparse
import os
import sys

from src import db, sbom_gen, correlate, score, vex, drift


SEVERITY_ORDER = {
    "Low": 0,
    "Medium": 1,
    "High": 2,
    "Critical": 3,
}


def cmd_scan(args):
    db.init_db()

    print(f"[1/5] parsing {args.manifest}")

    components = sbom_gen.detect_and_parse(args.manifest)

    if not components:
        print("No components found - check the manifest format.")
        return 0

    print(f"    {len(components)} components found")

    ecosystem = components[0]["ecosystem"]

    project = (
        args.project
        or os.path.basename(
            os.path.dirname(
                os.path.abspath(args.manifest)
            )
        )
    )

    print("[2/5] generating CycloneDX SBOM")

    sbom = sbom_gen.build_cyclonedx(
        components,
        project
    )

    sbom_path = sbom_gen.write_sbom(
        sbom,
        f"output/{project}-sbom.json"
    )

    print(f"    wrote {sbom_path}")

    print("[3/5] correlating vulnerabilities")

    findings = correlate.correlate(
        components,
        use_nvd_fallback=not args.no_nvd
    )

    print("[4/5] enriching with EPSS and scoring risk")

    findings = score.score_findings(
        findings,
        components
    )

    print("[5/5] persisting to database")

    scan_id = db.create_scan(
        project,
        ecosystem
    )

    for comp, flist in zip(components, findings):

        component_id = db.insert_component(
            scan_id,
            comp
        )

        for vuln in flist:
            db.insert_vulnerability(
                component_id,
                vuln
            )

    db.update_scan_totals(scan_id)

    # Apply scoring + VEX status to stored rows
    _finalize_scan(
        scan_id,
        findings,
        components
    )

    rows = db.get_scan_findings(scan_id)

    vex_doc = vex.build_vex_document(
        rows,
        project
    )

    vex_path = vex.write_vex(
        vex_doc,
        f"output/{project}-vex.json"
    )

    _print_summary(
        scan_id,
        rows,
        sbom_path,
        vex_path
    )

    return _exit_code(
        rows,
        args.fail_on
    )


def _finalize_scan(
    scan_id,
    findings,
    components
):
    """Write computed scores and VEX statuses back to the database."""

    with db.get_connection() as conn:

        for comp, flist in zip(
            components,
            findings
        ):

            for v in flist:

                status = vex.determine_vex_status(
                    comp["version"],
                    v.get("fix_version")
                )

                conn.execute(
                    """
                    UPDATE vulnerabilities
                    SET epss_score = ?,
                        risk_score = ?,
                        severity = ?,
                        vex_status = ?
                    WHERE cve_id = ?
                    AND component_id IN (
                        SELECT component_id
                        FROM components
                        WHERE scan_id = ?
                        AND package_name = ?
                    )
                    """,
                    (
                        v.get("epss_score"),
                        v.get("risk_score"),
                        v.get("severity"),
                        status,
                        v.get("cve_id"),
                        scan_id,
                        comp["name"],
                    )
                )


def _print_summary(
    scan_id,
    rows,
    sbom_path,
    vex_path
):
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for r in rows:
        counts[r["severity"]] = (
            counts.get(r["severity"], 0) + 1
        )

    print("\n" + "=" * 62)
    print(f" SCAN #{scan_id} COMPLETE")
    print("=" * 62)

    print(f" Vulnerabilities : {len(rows)}")

    print(
        f" Critical {counts['Critical']:<4} "
        f"High {counts['High']:<4} "
        f"Medium {counts['Medium']:<4} "
        f"Low {counts['Low']}"
    )

    print(f" SBOM : {sbom_path}")
    print(f" VEX : {vex_path}")

    top = rows[:5]

    if top:

        print("\n Highest risk findings:")

        for r in top:

            print(
                f" {r['risk_score']:>6.2f} "
                f"{r['severity']:<9} "
                f"{r['cve_id']:<18} "
                f"{r['package_name']}@{r['version']}"
            )

    print("=" * 62 + "\n")


def _exit_code(rows, fail_on):
    """Return 1 if any finding meets/exceeds the fail threshold."""

    if not fail_on:
        return 0

    threshold = SEVERITY_ORDER.get(
        fail_on,
        3
    )

    blocking = [
        r
        for r in rows
        if SEVERITY_ORDER.get(
            r["severity"],
            0
        ) >= threshold
    ]

    if blocking:

        print(
            f"BUILD FAILED: {len(blocking)} "
            f"finding(s) at or above {fail_on}"
        )

        for r in blocking[:10]:

            print(
                f" - {r['cve_id']} in "
                f"{r['package_name']}@{r['version']} "
                f"(risk {r['risk_score']}) -> "
                f"fix: {r['fix_version'] or 'none'}"
            )

        return 1

    print(
        f"BUILD PASSED: no findings at or above {fail_on}"
    )

    return 0


def cmd_drift(args):

    old_id, new_id = drift.latest_two_scans(
        args.project
    )

    if not old_id:

        print(
            "Need at least two scans of the same project "
            "to compare."
        )

        return 0

    diff = drift.compare_scans(
        old_id,
        new_id
    )

    print(
        f"\nDrift: scan #{old_id} -> #{new_id}"
    )

    print(
        drift.summarize_drift(diff)
    )

    for v in diff["new_vulns"][:10]:

        print(
            f" NEW {v['severity']:<9} "
            f"{v['cve_id']:<18} "
            f"{v['package_name']}"
        )

    for v in diff["resolved_vulns"][:10]:

        print(
            f" FIXED {v['severity']:<9} "
            f"{v['cve_id']:<18} "
            f"{v['package_name']}"
        )

    for c in diff["version_changes"]:

        print(
            f" BUMP {c['package_name']}: "
            f"{c['old_version']} -> "
            f"{c['new_version']}"
        )

    return 0


def cmd_list(args):

    for s in db.list_scans():

        print(
            f" #{s['scan_id']:<4} "
            f"{s['project_name']:<20} "
            f"{s['scan_date']} "
            f"{s['total_components']} comps "
            f"{s['total_vulns']} vulns"
        )

    return 0


def main():

    parser = argparse.ArgumentParser(
        description="SBOM & dependency vulnerability scanner"
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True
    )

    p_scan = sub.add_parser(
        "scan",
        help="scan a manifest file"
    )

    p_scan.add_argument(
        "manifest"
    )

    p_scan.add_argument(
        "--project",
        help="project name for scan history"
    )

    p_scan.add_argument(
        "--fail-on",
        choices=[
            "Critical",
            "High",
            "Medium",
            "Low"
        ],
        help="exit 1 if a finding at/above this band exists"
    )

    p_scan.add_argument(
        "--no-nvd",
        action="store_true",
        help="skip the NVD fallback (much faster)"
    )

    p_scan.set_defaults(
        func=cmd_scan
    )

    p_drift = sub.add_parser(
        "drift",
        help="compare the two latest scans"
    )

    p_drift.add_argument(
        "--project",
        required=True
    )

    p_drift.set_defaults(
        func=cmd_drift
    )

    p_list = sub.add_parser(
        "list",
        help="list all scans"
    )

    p_list.set_defaults(
        func=cmd_list
    )

    args = parser.parse_args()

    sys.exit(
        args.func(args)
    )


if __name__ == "__main__":
    main()