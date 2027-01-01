# SBOM Scanner

A Python-based Software Composition Analysis (SCA) tool for identifying vulnerable dependencies, generating SBOMs and prioritizing security findings.

The idea behind this project is to go beyond simply listing CVEs. A vulnerability with a high CVSS score is not necessarily the one that should be addressed first. By combining technical severity, exploitation probability and dependency information, the scanner helps prioritize remediation.

## Features

- CycloneDX 1.5 SBOM generation
- Vulnerability detection through OSV.dev and CVSS enrichment through NVD
- EPSS-based vulnerability prioritization
- Direct and transitive dependency analysis for npm lockfiles
- Custom risk-scoring engine
- VEX document generation
- Scan history and dependency drift detection
- Interactive Streamlit dashboard
- GitHub Actions security gate

## How it works

```
Dependency manifest
        |
   SBOM generation
        |
   OSV / CVSS lookup
        |
   EPSS enrichment
        |
   Risk calculation
        |
   SQLite database
        |
        +-- Streamlit dashboard
        +-- VEX reports
        +-- Drift detection
        +-- CI/CD security gate
```

### Supported manifests

| Ecosystem | File |
|---|---|
| Python | `requirements.txt` |
| Node.js | `package.json` |
| Node.js | `package-lock.json` (v2/v3) |

Exact dependency versions are required. For npm projects, using a lockfile is recommended to include transitive dependencies.

## Risk scoring

Instead of ranking findings exclusively by CVSS, the scanner calculates a custom risk score between 0 and 100.

```
Risk = (CVSS_normalized × 0.50)
     + (EPSS_normalized × 0.35)
     + (Dependency_factor × 0.15)
```

| Factor | Weight |
|---|---:|
| CVSS — technical severity | 50% |
| EPSS — exploitation probability | 35% |
| Direct or transitive dependency | 15% |

The resulting score is classified into four risk bands:

| Score | Risk level |
|---|---|
| 80–100 | Critical |
| 60–79.99 | High |
| 30–59.99 | Medium |
| Below 30 | Low |

Missing vulnerability metrics remain unknown. Conservative upper bounds are used for risk calculation to avoid underestimating potentially dangerous findings.

This is a custom prioritization model, not a replacement for CVSS or an actual code-level reachability assessment.

## Getting started

**Prerequisites:** Python 3.12 and an internet connection for vulnerability API queries.

```bash
git clone https://github.com/KHULA-SH/sbom-scanner.git
cd sbom-scanner
python -m pip install -r requirements.txt
```

Using a Python virtual environment is recommended.

### Scan Python dependencies

```bash
python main.py scan samples/vulnerable-requirements.txt --project demo
```

### Scan npm dependencies

```bash
python main.py scan samples/vulnerable-package.json --project npm-demo
```

### Launch the dashboard

```bash
streamlit run src/dashboard.py
```

The dashboard provides vulnerability details, risk distribution, CVSS and EPSS comparisons, dependency filters, scan history and downloadable reports.

### Compare scans

```bash
python main.py drift --project demo
```

Drift detection compares two successive scans to identify:

- Added or removed dependencies
- Version changes
- Newly reported vulnerabilities
- Vulnerabilities no longer reported
- Changes in risk classification

## CI/CD integration

The repository includes a GitHub Actions workflow that runs automated tests, scans the project's dependencies and applies a configurable security threshold.

```bash
python main.py scan requirements.txt \
  --project sbom-scanner \
  --fail-on Critical \
  --no-nvd
```

| Exit code | Meaning |
|---|---|
| `0` | Scan completed and security gate passed |
| `1` | Configured risk threshold exceeded |
| `2` | Scan failed or could not be completed reliably |

An unavailable vulnerability API is treated as a scan error rather than a clean result.

## Project structure

```
sbom-scanner/
├── .github/workflows/
│   └── sbom-scan.yml
├── src/
│   ├── sbom_gen.py
│   ├── correlate.py
│   ├── score.py
│   ├── vex.py
│   ├── drift.py
│   ├── db.py
│   └── dashboard.py
├── samples/
├── tests/
├── main.py
└── requirements.txt
```

## Tests

```bash
pytest -q
```

The test suite covers risk calculation, dependency parsing, API failure handling, pagination, VEX status, database consistency, drift detection and CLI exit codes.

API responses are mocked for reproducible regression testing.

## Limitations

The current implementation focuses on Python and npm dependencies. Vulnerability detection relies on package versions and available advisory data; it does not establish whether vulnerable code is reachable or exploitable within the application.

VEX findings therefore remain under investigation until sufficient evidence is available. Full CycloneDX schema conformance has not yet been verified.

## Technologies

Python · Streamlit · SQLite · CycloneDX · OSV · NVD · EPSS · GitHub Actions · Pytest
