"""Vulnerability correlation against OSV.dev, with NVD as a CVSS fallback."""

import time
import requests
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion


class ScanIncomplete(RuntimeError):
    """Required vulnerability evidence is unavailable or incomplete."""


OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

HEADERS = {
    "User-Agent": "sbom-scanner/1.0 (academic project)"
}

TIMEOUT = 20


def _post_with_retry(url, payload, retries=3, backoff=2):
    """
    POST with retry logic and exponential backoff.

    Retries are useful because public APIs can temporarily
    rate-limit requests or experience timeouts.
    """

    for attempt in range(retries):

        try:

            resp = requests.post(
                url,
                json=payload,
                headers=HEADERS,
                timeout=TIMEOUT
            )

            if resp.status_code == 429:

                wait = backoff ** (attempt + 1)

                print(
                    f"  [rate-limited] waiting {wait}s"
                )

                time.sleep(wait)
                continue

            resp.raise_for_status()

            return resp.json()

        except requests.RequestException as exc:

            wait = backoff ** (attempt + 1)

            print(
                f"  [retry {attempt + 1}/{retries}] "
                f"{exc} - waiting {wait}s"
            )

            time.sleep(wait)

    print(f"  [give up] {url}")

    return None


def _get_with_retry(url, params=None, retries=3, backoff=3):
    """
    GET with retry logic.
    """

    for attempt in range(retries):

        try:

            resp = requests.get(
                url,
                params=params,
                headers=HEADERS,
                timeout=TIMEOUT
            )

            if resp.status_code == 429:

                time.sleep(
                    backoff ** (attempt + 1)
                )

                continue

            resp.raise_for_status()

            return resp.json()

        except requests.RequestException:

            time.sleep(
                backoff ** (attempt + 1)
            )

    return None


def query_osv_batch(components):
    """
    Query OSV for many components at once.

    Returns:
        {
            index_in_components: [vulnerability_id, ...]
        }
    """

    queries = [
        {
            "package": {
                "name": c["name"],
                "ecosystem": c["ecosystem"]
            },
            "version": c["version"]
        }
        for c in components
    ]

    matches = {}
    # Bound batch size, validate response cardinality, and follow each result's pages.
    for offset in range(0, len(queries), 100):
        pending = [(offset + i, query, set()) for i, query in enumerate(queries[offset:offset + 100])]
        while pending:
            result = _post_with_retry(OSV_BATCH_URL, {"queries": [q for _, q, _ in pending]})
            entries = result.get("results") if isinstance(result, dict) else None
            if not isinstance(entries, list) or len(entries) != len(pending):
                raise ScanIncomplete("OSV batch query failed or returned incomplete results")
            next_pending = []
            for (index, query, seen), entry in zip(pending, entries):
                if not isinstance(entry, dict) or "error" in entry:
                    raise ScanIncomplete("OSV returned an invalid package result")
                vulns = entry.get("vulns", [])
                if not isinstance(vulns, list):
                    raise ScanIncomplete("OSV returned an invalid vulnerability list")
                for item in vulns:
                    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
                        raise ScanIncomplete("OSV returned an invalid vulnerability ID")
                    ids = matches.setdefault(index, [])
                    if item["id"] not in ids:
                        ids.append(item["id"])
                token = entry.get("next_page_token")
                if token:
                    if not isinstance(token, str) or token in seen:
                        raise ScanIncomplete("OSV pagination repeated a token")
                    next_pending.append((index, {**query, "page_token": token}, seen | {token}))
            pending = next_pending
    return matches


def fetch_vuln_details(vuln_id):
    """
    Fetch the complete OSV record for one vulnerability.
    """

    return _get_with_retry(
        OSV_VULN_URL + vuln_id
    )


def extract_cve_id(osv_record):
    """
    Extract a CVE identifier from an OSV record.

    OSV's primary ID can be a GHSA identifier.
    The CVE may instead appear in aliases.
    """

    if osv_record.get("id", "").startswith("CVE-"):
        return osv_record["id"]

    for alias in osv_record.get("aliases", []):

        if alias.startswith("CVE-"):
            return alias

    return None


def extract_cvss(osv_record):
    """
    Extract CVSS score and vector from an OSV record.

    OSV often provides the CVSS vector.
    We calculate the numeric score locally.
    """

    for sev in osv_record.get("severity", []):

        vector = sev.get("score", "")

        if vector.startswith("CVSS:3"):

            try:
                from cvss import CVSS3

                return (
                    float(
                        CVSS3(vector).base_score
                    ),
                    vector
                )

            except Exception:
                continue

        if vector.startswith("CVSS:4"):

            try:
                from cvss import CVSS4

                return (
                    float(
                        CVSS4(vector).base_score
                    ),
                    vector
                )

            except Exception:
                continue

    return None, None


def _comparable(version, ecosystem):
    """Only compare versions we can interpret conservatively."""
    if ecosystem == "npm":
        import re
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("Non-stable npm version")
        return tuple(int(part) for part in version.split("."))
    if ecosystem == "PyPI":
        return Version(version)
    raise ValueError("Unsupported ecosystem")


def extract_fix_version(osv_record, component):
    """Return a fix only for this package and the applicable affected interval."""
    ecosystem = component["ecosystem"]
    normalize = canonicalize_name if ecosystem == "PyPI" else lambda x: x
    candidates = set()
    try:
        installed = _comparable(component["version"], ecosystem)
        for affected in osv_record.get("affected", []):
            pkg = affected.get("package", {})
            if pkg.get("ecosystem") != ecosystem or normalize(pkg.get("name", "")) != normalize(component["name"]):
                continue
            for rng in affected.get("ranges", []):
                if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                start = None
                active = False
                for event in rng.get("events", []):
                    if "introduced" in event:
                        start = None if event["introduced"] == "0" else _comparable(event["introduced"], ecosystem)
                        active = True
                    elif "fixed" in event:
                        end = _comparable(event["fixed"], ecosystem)
                        if active and (start is None or installed >= start) and installed < end:
                            candidates.add(event["fixed"])
                        active = False
                    elif "last_affected" in event or "limit" in event:
                        active = False
                # An open affected range makes a candidate unreliable.
                if active and (start is None or installed >= start):
                    return None
    except (ValueError, TypeError, InvalidVersion):
        return None
    return next(iter(candidates)) if len(candidates) == 1 else None


def fetch_cvss_from_nvd(cve_id):
    """
    Fallback to NVD when OSV does not provide
    usable severity information.
    """

    data = _get_with_retry(
        NVD_URL,
        params={"cveId": cve_id}
    )

    # Respect NVD public API rate limits.
    time.sleep(6)

    if not data or not data.get(
        "vulnerabilities"
    ):
        return None, None

    metrics = (
        data["vulnerabilities"][0]["cve"]
        .get("metrics", {})
    )

    for key in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ):

        if key in metrics and metrics[key]:

            cvss_data = metrics[key][0]["cvssData"]

            return (
                float(cvss_data["baseScore"]),
                cvss_data.get("vectorString")
            )

    return None, None


def correlate(
    components,
    use_nvd_fallback=True
):
    """
    Perform the complete vulnerability
    correlation process.

    Returns a list parallel to components.
    Each element contains the vulnerabilities
    affecting that component.
    """

    print(
        f"[correlate] querying OSV.dev for "
        f"{len(components)} components..."
    )

    matches = query_osv_batch(components)

    print(
        f"[correlate] "
        f"{len(matches)} components have "
        f"known vulnerabilities"
    )

    findings = [
        []
        for _ in components
    ]

    detail_cache = {}

    for idx, vuln_ids in matches.items():

        component = components[idx]

        for vuln_id in vuln_ids:

            # Avoid requesting the same
            # vulnerability multiple times.
            if vuln_id not in detail_cache:

                detail_cache[vuln_id] = (
                    fetch_vuln_details(vuln_id)
                )

            record = detail_cache[vuln_id]

            if not isinstance(record, dict) or record.get("id") != vuln_id:
                raise ScanIncomplete(f"OSV details unavailable or invalid for {vuln_id}")

            cve_id = extract_cve_id(record)

            cvss_score, cvss_vector = (
                extract_cvss(record)
            )

            # NVD is only used when
            # OSV has no CVSS information.
            if (
                cvss_score is None
                and use_nvd_fallback
                and cve_id
            ):

                print(
                    f"  [nvd fallback] {cve_id}"
                )

                cvss_score, cvss_vector = (
                    fetch_cvss_from_nvd(
                        cve_id
                    )
                )

            findings[idx].append({

                "osv_id": record.get("id"),

                "cve_id": (
                    cve_id
                    or record.get("id")
                ),

                "summary": (
                    record.get("summary")
                    or record.get("details", "")[:200]
                    or "No summary available"
                ),

                "cvss_score": cvss_score,

                "cvss_vector": cvss_vector,

                "fix_version": (
                    extract_fix_version(
                        record,
                        component
                    )
                ),
            })

        print(
            f"  {component['name']}@"
            f"{component['version']}: "
            f"{len(findings[idx])} vulnerabilities"
        )

    return findings