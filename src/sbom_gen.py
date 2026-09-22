"""Manifest parsing and CycloneDX 1.5 SBOM generation."""

import json
import os
import re
import uuid
from datetime import datetime, timezone


# OSV.dev ecosystem identifiers (case matters)
ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"


def parse_requirements_txt(path):
    """
    Parse a pip requirements.txt into component dictionaries.

    Handles:
    - pinned versions: pkg==1.0
    - comments
    - blank lines
    - environment markers
    - extras

    Unpinned entries are skipped because we need a concrete
    version to query vulnerability databases.
    """

    components = []

    with open(path, "r", encoding="utf-8") as fh:

        for raw in fh:

            line = raw.strip()

            # Ignore blank lines, comments and options
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            # Remove environment markers
            line = line.split(";")[0].strip()

            match = re.match(
                r"^([A-Za-z0-9._-]+)\s*(\[[^\]]+\])?\s*==\s*([^\s]+)$",
                line
            )

            if not match:
                print(f"  [skip] unpinned or unsupported: {line}")
                continue

            name, _extras, version = match.groups()

            name = name.lower()

            components.append({
                "name": name,
                "version": version,
                "ecosystem": ECOSYSTEM_PYPI,
                "purl": f"pkg:pypi/{name}@{version}",
                "is_direct": True,
            })

    return components


def parse_package_json(path):
    """
    Parse npm package.json dependencies and devDependencies.
    """

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    components = []

    for section, direct in (
        ("dependencies", True),
        ("devDependencies", True)
    ):

        for name, spec in data.get(section, {}).items():

            version = _clean_npm_version(spec)

            if not version:
                print(
                    f"  [skip] unresolvable npm range: "
                    f"{name} {spec}"
                )
                continue

            components.append({
                "name": name,
                "version": version,
                "ecosystem": ECOSYSTEM_NPM,
                "purl": f"pkg:npm/{name}@{version}",
                "is_direct": direct,
            })

    return components


def parse_package_lock_json(path):
    """
    Parse package-lock.json.

    This is where transitive dependencies appear.

    lockfileVersion 2/3 store packages under "packages",
    for example:

        node_modules/lodash

    Direct dependencies are determined from the root package.json
    dependency list stored in packages[""].
    """

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    direct_names = set(
        data.get("packages", {})
        .get("", {})
        .get("dependencies", {})
    )

    components = []

    for pkg_path, meta in data.get("packages", {}).items():

        if not pkg_path or "version" not in meta:
            continue

        name = pkg_path.split("node_modules/")[-1]

        components.append({
            "name": name,
            "version": meta["version"],
            "ecosystem": ECOSYSTEM_NPM,
            "purl": f"pkg:npm/{name}@{meta['version']}",
            "is_direct": name in direct_names,
        })

    return components


def _clean_npm_version(spec):
    """
    Convert common npm version specifications into a concrete version.

    Examples:
        ^4.17.15  -> 4.17.15
        ~1.2.0    -> 1.2.0
        >=2.0.0   -> 2.0.0

    Returns None when the version cannot be resolved safely.
    """

    if not isinstance(spec, str):
        return None

    cleaned = spec.lstrip("^~>=<v ").strip()

    return (
        cleaned
        if re.match(r"^\d+\.\d+", cleaned)
        else None
    )


def detect_and_parse(path):
    """
    Select the appropriate parser based on the filename.
    """

    filename = os.path.basename(path).lower()

    if filename == "requirements.txt" or filename.endswith(
        "requirements.txt"
    ):
        return parse_requirements_txt(path)

    if filename == "package-lock.json":
        return parse_package_lock_json(path)

    if filename.endswith("package.json"):
        return parse_package_json(path)

    raise ValueError(
        f"Unsupported manifest type: {filename}"
    )


def build_cyclonedx(components, project_name):
    """
    Produce a CycloneDX 1.5 SBOM document as a Python dictionary.
    """

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,

        "metadata": {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds"),

            "tools": [
                {
                    "vendor": "ENSIASD",
                    "name": "sbom-scanner",
                    "version": "1.0.0",
                }
            ],

            "component": {
                "type": "application",
                "name": project_name,
                "version": "1.0.0",
                "bom-ref": f"app-{project_name}",
            },
        },

        "components": [
            {
                "type": "library",

                "bom-ref": c["purl"],

                "name": c["name"],

                "version": c["version"],

                "purl": c["purl"],

                "scope": "required",

                "properties": [
                    {
                        "name": "scanner:is_direct",
                        "value": str(
                            c.get("is_direct", True)
                        ),
                    }
                ],
            }

            for c in components
        ],
    }


def write_sbom(sbom, out_path):
    """
    Write the SBOM dictionary to a JSON file.
    """

    os.makedirs(
        os.path.dirname(out_path),
        exist_ok=True
    )

    with open(
        out_path,
        "w",
        encoding="utf-8"
    ) as fh:

        json.dump(
            sbom,
            fh,
            indent=2
        )

    return out_path