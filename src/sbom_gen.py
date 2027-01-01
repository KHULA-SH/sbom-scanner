"""Strict manifest parsing and CycloneDX 1.5 SBOM generation."""
import json
import os
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import quote
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"
# Exact npm releases only: a range lower bound is not an installed version.
NPM_VERSION = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")


def component(name, version, ecosystem, direct=True):
    if ecosystem == ECOSYSTEM_PYPI:
        name = canonicalize_name(name)
    purl = f"pkg:{ecosystem.lower()}/{quote(name, safe='/')}@{quote(version, safe='.')}"
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "purl": purl, "is_direct": direct}


def unique_components(components):
    result = {}
    for c in components:
        if c["purl"] in result:
            result[c["purl"]]["is_direct"] |= c["is_direct"]
        else:
            result[c["purl"]] = c
    return list(result.values())


def parse_requirements_txt(path):
    components = []
    # BOM is accepted; comments are removed only when separated by whitespace.
    with open(path, encoding="utf-8-sig") as fh:
        for number, raw in enumerate(fh, 1):
            line = re.split(r"\s+#", raw.strip(), maxsplit=1)[0].strip()
            if not line or line.startswith("#"):
                continue
            try:
                req = Requirement(line)
                specs = list(req.specifier)
                if req.url or len(specs) != 1 or specs[0].operator != "==" or "*" in specs[0].version:
                    raise ValueError("requires an exact version")
                version = specs[0].version
                Version(version)
            except (InvalidRequirement, InvalidVersion, ValueError) as exc:
                raise ValueError(f"{path}:{number}: unsupported or unpinned requirement; provide a fully pinned manifest") from exc
            # Include all marker variants conservatively rather than infer the target environment.
            components.append(component(req.name, version, ECOSYSTEM_PYPI))
    return unique_components(components)


def _read_json(path):
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Manifest must be a JSON object")
    return data


def _clean_npm_version(spec):
    if isinstance(spec, str) and NPM_VERSION.fullmatch(spec):
        return spec
    return None


def parse_package_json(path):
    data = _read_json(path)
    components = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        dependencies = data.get(section, {})
        if not isinstance(dependencies, dict):
            raise ValueError(f"Invalid npm {section}")
        for name, spec in dependencies.items():
            version = _clean_npm_version(spec)
            if version is None:
                raise ValueError(f"{name}: non-exact npm version {spec!r}; scan package-lock.json instead")
            components.append(component(name, version, ECOSYSTEM_NPM))
    return unique_components(components)


def parse_package_lock_json(path):
    data = _read_json(path)
    packages = data.get("packages")
    if data.get("lockfileVersion") not in (2, 3) or not isinstance(packages, dict) or "" not in packages:
        raise ValueError("Only npm package-lock versions 2 and 3 are supported")
    root = packages[""]
    direct_names = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        direct_names.update(root.get(section, {}))
    components = []
    for pkg_path, meta in packages.items():
        if not pkg_path:
            continue
        if not isinstance(meta, dict) or not pkg_path.startswith("node_modules/") or meta.get("link"):
            raise ValueError(f"Unsupported workspace/link entry: {pkg_path}")
        version = _clean_npm_version(meta.get("version"))
        if version is None:
            raise ValueError(f"Unresolved lockfile package: {pkg_path}")
        name = pkg_path.split("node_modules/")[-1]
        direct = pkg_path == f"node_modules/{name}" and name in direct_names
        # An alias must not be mistaken for the package it points to.
        actual_name = meta.get("name", name)
        components.append(component(actual_name, version, ECOSYSTEM_NPM, direct))
    return unique_components(components)


def detect_and_parse(path):
    filename = os.path.basename(path).lower()
    if filename.endswith("requirements.txt"):
        return parse_requirements_txt(path)
    if filename == "package-lock.json":
        return parse_package_lock_json(path)
    if filename.endswith("package.json"):
        return parse_package_json(path)
    raise ValueError(f"Unsupported manifest type: {filename}")


def build_cyclonedx(components, project_name):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "ENSIASD", "name": "sbom-scanner", "version": "1.0.0"}],
            "component": {"type": "application", "name": project_name,
                          "bom-ref": f"app-{project_name}"},
        },
        "components": [{"type": "library", "bom-ref": c["purl"], "name": c["name"],
                        "version": c["version"], "purl": c["purl"],
                        "properties": [{"name": "scanner:is_direct", "value": str(c["is_direct"]).lower()}]}
                       for c in components],
    }


def write_sbom(sbom, out_path):
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=2)
    return out_path
