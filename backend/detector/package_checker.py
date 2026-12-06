import json
import os
import sys
import urllib.parse

import requests

from detector.dynamic.results import ScanResults
from outbound_requests import safe_get

SKIP_DIRS = {"node_modules", ".git", "dist", "build"}
# Versions that point somewhere other than the npm registry - we can't check these
NON_REGISTRY = ("file:", "link:", "git", "http", "workspace:", "npm:", "github:")
MAX_PACKAGES = 300


def find_package_jsons(directory):
    found = []
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        if "package.json" in files:
            found.append(os.path.join(root, "package.json"))
    return found


def package_exists(name):
    """True = on npm, False = npm says it does not exist, None = could not tell (e.g. no internet)."""
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    try:
        response = safe_get(url, timeout=8, headers={"Accept": "application/vnd.npm.install-v1+json"})
    except requests.RequestException:
        return None
    if response.status_code == 200:
        return True
    if response.status_code == 404:
        return False
    return None


def check_packages(directory) -> ScanResults:
    results = ScanResults()
    processed = set()
    registry_checked = 0
    registry_failed = False
    has_findings = False
    has_invalid_manifest = False
    has_non_registry = False
    hit_package_limit = False

    for path in find_package_jsons(directory):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, UnicodeError, json.JSONDecodeError):
            has_invalid_manifest = True
            continue

        relative = os.path.relpath(path, directory)
        if not isinstance(data, dict):
            has_invalid_manifest = True
            continue

        dependencies = {}
        for field in ("dependencies", "devDependencies"):
            if field not in data:
                continue
            manifest_dependencies = data[field]
            if not isinstance(manifest_dependencies, dict):
                has_invalid_manifest = True
                continue
            dependencies.update(manifest_dependencies)

        for name, version in dependencies.items():
            if name in processed:
                continue
            if not isinstance(version, str):
                has_invalid_manifest = True
                continue
            if version.startswith(NON_REGISTRY):
                processed.add(name)
                has_non_registry = True
                continue
            if registry_checked >= MAX_PACKAGES:
                hit_package_limit = True
                continue

            processed.add(name)
            registry_checked += 1
            exists = package_exists(name)
            if exists is None:
                registry_failed = True
            elif exists is False:
                has_findings = True
                results.append({
                    "type": "vibepen-nonexistent-package",
                    "title": "vibepen-nonexistent-package",
                    "evidence": f'"{name}": "{version}"',
                    "location": f"{relative} (dependencies)",
                    "severity": "ERROR",
                    "message": f'The package "{name}" does not exist on npm. AI tools sometimes invent package names.',
                    "description": f'The package "{name}" does not exist on npm.',
                })

    scanner = "Package dependency scan"
    if registry_checked:
        if registry_failed:
            results.add_error(
                scanner,
                "npm registry lookups",
                "One or more npm package lookups could not be completed.",
            )
        else:
            results.check_results.append({
                "id": "package-dependency-scan-npm-registry-lookups",
                "label": "npm registry lookups",
                "scanner": scanner,
                "status": "finding" if has_findings else "passed",
                "detail": (
                    "One or more packages were confirmed missing from npm."
                    if has_findings
                    else "All checked packages were found on npm."
                ),
            })
    if has_invalid_manifest:
        results.add_error(
            scanner,
            "Package manifests",
            "One or more package manifests could not be read or parsed.",
        )
    if has_non_registry:
        results.add_skipped(
            scanner,
            "Non-registry dependencies",
            "Dependencies from non-registry sources were not checked against npm.",
        )
    if hit_package_limit:
        results.add_skipped(
            scanner,
            "Package limit",
            f"Scanning was limited to {MAX_PACKAGES} unique npm packages.",
        )
    return results


if __name__ == "__main__":
    folder = sys.argv[1] if len(sys.argv) > 1 else "."
    results = check_packages(folder)
    print(f"Found {len(results)} package problem(s)")
    for item in results:
        print(" -", item["evidence"], "in", item["location"])
    for check in results.check_results:
        if check["status"] in {"error", "skipped"}:
            print(f" - {check['label']}: {check['detail']}")