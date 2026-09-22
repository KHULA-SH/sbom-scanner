"""Vulnerability correlation against OSV.dev, with NVD as a CVSS fallback."""

import time
import requests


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

    result = _post_with_retry(
        OSV_BATCH_URL,
        {"queries": queries}
    )

    if not result:
        return {}

    # A result can contain next_page_token when
    # there are many vulnerabilities.
    # We intentionally do not paginate in this MVP.
    matches = {}

    for idx, entry in enumerate(
        result.get("results", [])
    ):

        ids = [
            v["id"]
            for v in entry.get("vulns", [])
        ]

        if ids:
            matches[idx] = ids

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


def extract_fix_version(osv_record, ecosystem):
    """
    Find the first version that fixes the vulnerability.
    """

    for affected in osv_record.get(
        "affected", []
    ):

        pkg_eco = (
            affected
            .get("package", {})
            .get("ecosystem")
        )

        if pkg_eco and pkg_eco != ecosystem:
            continue

        for rng in affected.get(
            "ranges", []
        ):

            for event in rng.get(
                "events", []
            ):

                if "fixed" in event:
                    return event["fixed"]

    return None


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

            if not record:
                continue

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
                        component["ecosystem"]
                    )
                ),
            })

        print(
            f"  {component['name']}@"
            f"{component['version']}: "
            f"{len(findings[idx])} vulnerabilities"
        )

    return findings