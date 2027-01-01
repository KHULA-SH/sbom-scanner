"""Offline regression tests for phase-one scanner correctness."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import main
from src import correlate, db, drift, sbom_gen, score, vex


def pkg(name="demo", version="1.0.0", ecosystem="npm"):
    return sbom_gen.component(name, version, ecosystem)


def finding(cve="CVE-2024-1234", risk=80):
    return {"cve_id": cve, "osv_id": cve, "risk_score": risk,
            "severity": score.severity_band(risk), "cvss_score": 9.8,
            "epss_score": 0.5, "fix_version": "2.0.0"}


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db_patch = patch.object(db, "DB_PATH", str(self.root / "scans.db"))
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)
        db.init_db()

    def manifest(self, name, content):
        path = self.root / name
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return str(path)

    def test_pypi_bom_canonical_name_and_inline_comments(self):
        path = self.manifest("requirements.txt", "\ufeffDemo_Pkg==1.0 # comment\n")
        self.assertEqual(sbom_gen.detect_and_parse(path), [pkg("demo-pkg", "1.0", "PyPI")])

    def test_unpinned_requirement_is_not_silently_skipped(self):
        path = self.manifest("requirements.txt", "requests>=2\n")
        with self.assertRaises(ValueError):
            sbom_gen.detect_and_parse(path)

    def test_npm_range_is_rejected(self):
        path = self.manifest("package.json", {"dependencies": {"lodash": "^4.17.15"}})
        with self.assertRaisesRegex(ValueError, "package-lock"):
            sbom_gen.detect_and_parse(path)

    def test_npm_exact_version(self):
        path = self.manifest("package.json", {"dependencies": {"lodash": "4.17.15"}})
        self.assertEqual(sbom_gen.detect_and_parse(path)[0]["version"], "4.17.15")

    def test_npm_lock_multiple_versions_and_dev_dependencies(self):
        path = self.manifest("package-lock.json", {"lockfileVersion": 3, "packages": {
            "": {"devDependencies": {"foo": "1.0.0"}},
            "node_modules/foo": {"version": "1.0.0"},
            "node_modules/bar/node_modules/foo": {"version": "2.0.0"},
            "node_modules/baz/node_modules/foo": {"version": "2.0.0"},
        }})
        result = sbom_gen.detect_and_parse(path)
        self.assertEqual([(c["version"], c["is_direct"]) for c in result],
                         [("1.0.0", True), ("2.0.0", False)])

    def test_osv_unavailable_raises(self):
        with patch.object(correlate, "_post_with_retry", return_value=None):
            with self.assertRaises(correlate.ScanIncomplete):
                correlate.query_osv_batch([pkg()])

    def test_osv_missing_results_raises(self):
        with patch.object(correlate, "_post_with_retry", return_value={"results": []}):
            with self.assertRaises(correlate.ScanIncomplete):
                correlate.query_osv_batch([pkg()])

    def test_osv_empty_result_is_valid(self):
        with patch.object(correlate, "_post_with_retry", return_value={"results": [{}]}):
            self.assertEqual(correlate.query_osv_batch([pkg()]), {})

    def test_osv_pagination_and_index_mapping(self):
        responses = [{"results": [{"vulns": [{"id": "A"}], "next_page_token": "next"}, {}]},
                     {"results": [{"vulns": [{"id": "A"}, {"id": "B"}]}]}]
        with patch.object(correlate, "_post_with_retry", side_effect=responses) as mock:
            self.assertEqual(correlate.query_osv_batch([pkg(), pkg("other")]), {0: ["A", "B"]})
            self.assertEqual(mock.call_args.args[1]["queries"][0]["page_token"], "next")

    def test_missing_advisory_details_invalidates_scan(self):
        with patch.object(correlate, "query_osv_batch", return_value={0: ["A"]}), \
             patch.object(correlate, "fetch_vuln_details", return_value=None):
            with self.assertRaises(correlate.ScanIncomplete):
                correlate.correlate([pkg()])

    def test_fix_version_matches_package_and_affected_interval(self):
        def affected(name, events):
            return {"package": {"name": name, "ecosystem": "npm"},
                    "ranges": [{"type": "SEMVER", "events": events}]}
        record = {"affected": [
            affected("wrong", [{"introduced": "0"}, {"fixed": "9.0.0"}]),
            affected("demo", [{"introduced": "0"}, {"fixed": "1.1.0"},
                              {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]),
        ]}
        self.assertEqual(correlate.extract_fix_version(record, pkg(version="2.0.1")), "2.1.0")
        self.assertIsNone(correlate.extract_fix_version(record, pkg(version="1.5.0")))

    def test_missing_epss_is_not_zero(self):
        self.assertGreater(score.calculate_risk_score(9.8, None, True),
                           score.calculate_risk_score(9.8, 0, True))
        with patch.object(score, "fetch_epss_scores", return_value={}):
            rows = score.score_findings([[finding()]], [pkg()])
        self.assertIsNone(rows[0][0]["epss_score"])

    def test_version_only_vex_remains_in_triage_and_ref_matches(self):
        c = pkg("@scope/demo", "1.0.0")
        row = {**finding(), "package_name": c["name"], "version": c["version"],
               "ecosystem": c["ecosystem"], "purl": c["purl"], "vex_status": "fixed"}
        doc = vex.build_vex_document([row], "demo", [c])
        statement = doc["vulnerabilities"][0]
        self.assertEqual(statement["analysis"]["state"], "in_triage")
        self.assertEqual(statement["affects"][0]["ref"], doc["components"][0]["bom-ref"])
        self.assertEqual(vex.determine_vex_status("9.0.0", "2.0.0"), "under_investigation")

    def test_db_preserves_same_package_different_versions(self):
        scan = db.save_scan("demo", "npm", [pkg(), pkg(version="2.0.0")],
                            [[finding(risk=90)], [finding(risk=45)]])
        rows = db.get_scan_findings(scan)
        self.assertEqual({r["version"]: r["risk_score"] for r in rows}, {"1.0.0": 90, "2.0.0": 45})

    def test_db_transaction_rolls_back(self):
        with self.assertRaises(KeyError):
            db.save_scan("demo", "npm", [pkg(), pkg("other")], [[finding()], [{}]])
        self.assertEqual(db.list_scans(), [])

    def test_drift_preserves_versions_and_historical_selection(self):
        first = db.save_scan("demo", "npm", [pkg(), pkg(version="2.0.0")],
                             [[finding()], [finding()]])
        second = db.save_scan("demo", "npm", [pkg(version="2.0.0")], [[finding()]])
        third = db.save_scan("demo", "npm", [pkg(version="3.0.0")], [[]])
        diff = drift.compare_scans(first, second)
        self.assertEqual([r["version"] for r in diff["resolved_vulns"]], ["1.0.0"])
        self.assertEqual(drift.latest_two_scans("demo", second), (first, second))
        self.assertNotEqual(db.artifact_path(first, "sbom"), db.artifact_path(third, "sbom"))

    def test_cli_failed_lookup_returns_two_without_persisting(self):
        path = self.manifest("requirements.txt", "demo==1.0\n")
        argv = ["main.py", "scan", path, "--fail-on", "Critical"]
        with patch("sys.argv", argv), patch.object(correlate, "correlate", side_effect=correlate.ScanIncomplete("offline")), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main.main(), 2)
        self.assertEqual(db.list_scans(), [])

    def test_security_gate_blocks_risk_threshold(self):
        row = {**finding(), "package_name": "demo", "version": "1.0.0"}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main._exit_code([row], "Critical"), 1)
            self.assertEqual(main._exit_code([], "Critical"), 0)

    def test_legacy_scans_are_not_drift_baselines(self):
        old = db.create_scan("demo", "npm")
        new = db.save_scan("demo", "npm", [pkg()], [[]])
        self.assertEqual(drift.latest_two_scans("demo", new), (None, None))
        self.assertEqual(db.list_scans("demo")[1]["coverage"], "legacy_unverified")

    def test_cli_success_writes_scan_specific_outputs(self):
        path = self.manifest("requirements.txt", "demo==1.0\n")
        argv = ["main.py", "scan", path, "--project", "../../outside", "--fail-on", "Critical"]
        previous = os.getcwd()
        try:
            os.chdir(self.root)
            with patch("sys.argv", argv), patch.object(correlate, "correlate", return_value=[[]]), \
                 patch.object(score, "fetch_epss_scores", return_value={}), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main.main(), 0)
            scan = db.list_scans()[0]["scan_id"]
            self.assertTrue(Path(db.artifact_path(scan, "sbom")).is_file())
            self.assertTrue(Path(db.artifact_path(scan, "vex")).is_file())
        finally:
            os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
