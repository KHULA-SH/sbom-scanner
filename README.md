# SBOM Scanner

A Python software composition analysis project for dependency inventory, vulnerability correlation, risk prioritization, VEX triage, and historical scan comparison.

## Quick start

Use Python 3.12 in a virtual environment.

```sh
python -m pip install -r requirements.txt
python main.py scan samples/vulnerable-requirements.txt --project demo --no-nvd
python main.py scan samples/vulnerable-package.json --project npm-demo --no-nvd
streamlit run src/dashboard.py
```

Scan your own pinned dependency manifest, not a sample, for actual security decisions.

```sh
python main.py scan requirements.txt --project sbom-scanner --fail-on Critical --no-nvd
python main.py list
python main.py drift --project sbom-scanner
pytest -q
```

## Security and reliability

- OSV queries identify affected package versions. Required lookup failures, malformed results, or unavailable advisory details abort the scan. Pagination is followed.
- CVSS (OSV/NVD) and EPSS enrich the custom risk score. A missing raw score remains unknown; risk uses the maximum possible value for that input as a conservative upper bound, not a probability estimate.
- Risk bands: Critical ≥80, High ≥60, Medium ≥30, Low otherwise. This is a custom prioritization model, not CVSS severity.
- CLI exit codes: 0 = scan succeeded and passed any configured gate, 1 = risk threshold exceeded, 2 = scan error/incomplete.
- Reports are stored in `output/scan-<id>-sbom.json` and `output/scan-<id>-vex.json`. Older project-level files cannot be associated reliably with historical scans.
- VEX statements remain in triage: a version-based advisory match does not demonstrate product-level exploitability or prove remediation. Candidate fix versions require compatibility checks and rescanning.
- Existing database scans are preserved and marked as legacy/unverified. Only new OSV-complete scans are used for drift baselines.

## Coverage and limitations

- Python: exact pinned requirements; environment marker variants are included conservatively. Direct-vs-transitive classification cannot be inferred from a flat requirements file.
- npm: exact package.json versions or package-lock.json v2/v3. Prefer lockfiles because package.json alone cannot reveal all transitive dependencies. Workspace links and unresolved versions are rejected rather than silently skipped.
- No code-level reachability analysis, full dependency graph, or CycloneDX schema conformance testing is implemented yet.
- A scan with no reported vulnerabilities is not proof the project is secure; databases can be incomplete or out of date.
- Live vulnerability API access is needed for actual scans. Regression tests use mocked API responses.
