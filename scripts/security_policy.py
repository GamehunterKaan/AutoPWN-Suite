# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Fail closed on dependency and static-analysis policy violations.

Scanners run without installing application dependencies or executing project code.
The JSON reports are retained even when a finding blocks the change or release.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

POLICY_ROOT = Path(__file__).resolve().parents[1] / ".security"
ALLOWED_LICENSES = {
    "Apache-2.0", "Apache-2.0 OR BSD-2-Clause", "Apache-2.0 OR BSD-3-Clause",
    "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MIT-0", "MPL-2.0", "PSF-2.0",
    "0BSD", "Unlicense", "Apache-2.0 OR MIT",
}
# Hash-pinned tools that build the release artifacts or run the policy's own static analysis. They are not
# shipped, so only known vulnerabilities (not licenses) gate them; PyInstaller, for example, is
# GPL-2.0-or-later with a bootloader exception.
BUILD_REQUIREMENTS = ("packaging/requirements-build.txt", "packaging/requirements-publish.txt",
                      ".security/requirements-bandit.txt")
JUSTIFICATIONS = {
    "component_not_present", "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def vex_exceptions(version, root=POLICY_ROOT, now=None):
    """Only recent, version/component-specific not_affected statements suppress."""
    now = now or datetime.now(timezone.utc)
    result = set()
    index = read_json(root / "vex/index.json")
    if index.get("schema_version") != 1 or not isinstance(index.get("documents"), list):
        raise ValueError("Invalid VEX feed index")
    product_id = f"pkg:github/GamehunterKaan/AutoPWN-Suite@{version}"
    for name in index["documents"]:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\.openvex\.json", name):
            raise ValueError("Invalid VEX document name")
        doc = read_json(root / "vex" / name)
        if (doc.get("@context") != "https://openvex.dev/ns/v0.2.0" or not doc.get("@id")
                or not doc.get("author") or not isinstance(doc.get("version"), int)
                or doc["version"] < 1 or not doc.get("statements")):
            raise ValueError("Invalid OpenVEX document")
        for statement in doc["statements"]:
            if statement.get("status") != "not_affected":
                continue
            if (statement.get("justification") not in JUSTIFICATIONS
                    or not statement.get("impact_statement", "").strip()
                    or not statement.get("status_notes", "").strip()):
                raise ValueError("Non-exploitability requires justification and evidence")
            assessed = datetime.fromisoformat(statement.get("timestamp", doc["timestamp"]).replace("Z", "+00:00"))
            if assessed.tzinfo is None or assessed > now or now - assessed > timedelta(days=90):
                raise ValueError("VEX assessment expired or has an invalid timestamp")
            vuln = statement["vulnerability"]
            ids = [vuln["name"], *vuln.get("aliases", [])]
            for product in statement.get("products", []):
                if product.get("@id") == product_id:
                    for component in product.get("subcomponents", []):
                        purl = component.get("@id", "")
                        if not purl.startswith("pkg:") or "@" not in purl:
                            raise ValueError("VEX component needs an exact versioned purl")
                        result.update((identifier, purl) for identifier in ids)
    return result


def evaluate_sca(report, version, root=POLICY_ROOT, expected=None, licenses=True, expected_names=None):
    exemptions = vex_exceptions(version, root)
    overrides = read_json(root / "license-overrides.json")
    packages = [p for source in report["results"] for p in source["packages"]]
    if not packages:
        raise ValueError("SCA produced no package inventory")
    found = set()
    violations = []
    for item in packages:
        package = item["package"]
        found.add((package["name"], package["version"]))
        purl = package.get("purl", "")
        for vuln in item.get("vulnerabilities", []):
            identifiers = [vuln["id"], *vuln.get("aliases", [])]
            # A known malicious distribution is never exempted as unreachable.
            malware = any(identifier.startswith("MAL-") for identifier in identifiers)
            # The Python requirements and the Alpine packages of the image block. The Debian packages of
            # the images up to 2.13.0 stay in the inventory and reports but do not block, for a signature
            # backfill; a known malicious package blocks in any ecosystem.
            if not package.get("ecosystem", "").startswith(("PyPI", "Alpine")) and not malware:
                continue
            if malware or not any((identifier, purl) in exemptions for identifier in identifiers):
                violations.append(f"{purl or package['name']}: {vuln['id']}")
        if licenses and package.get("ecosystem") == "PyPI":
            detected = item.get("licenses", [])
            if detected in (["non-standard"], ["UNKNOWN"]) and purl in overrides:
                correction = overrides[purl]
                if not correction.get("evidence", "").startswith("https://") or not re.fullmatch(r"[0-9a-f]{64}", correction.get("sha256", "")):
                    raise ValueError("License correction needs upstream evidence and digest")
                detected = [correction["license"]]
            if not detected or any(license_id not in ALLOWED_LICENSES for license_id in detected):
                violations.append(f"{purl}: unapproved/unknown license {detected}")
    if expected is not None and not expected.issubset(found):
        raise ValueError(f"SCA omitted locked packages: {sorted(expected - found)}")
    if expected_names is not None:
        installed = {re.sub(r"[-_.]+", "-", item["package"]["name"]).lower() for item in packages
                     if item["package"].get("ecosystem") == "PyPI"}
        if not expected_names.issubset(installed):
            raise ValueError(f"SCA omitted installed Python packages: {sorted(expected_names - installed)}")
    return violations, len(packages)


def build_tool_pins(repo):
    """(name, version) pairs pinned in the release build requirements, named the way OSV normalizes them."""
    pins = set()
    for name in BUILD_REQUIREMENTS:
        if not (repo / name).is_file():
            raise ValueError(f"Release source has no {name} (tags before v2.7.0 never had it)")
        text = (repo / name).read_text(encoding="utf-8")
        pins.update((re.sub(r"[-_.]+", "-", package).lower(), version)
                    for package, version in re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", text, re.MULTILINE))
    if not pins:
        raise ValueError("No pinned build tools found")
    return pins


def image_runtime_packages(repo):
    """Names (OSV-normalized) of the packages the image installs unconditionally from requirements-locked.txt."""
    path = repo / "requirements-locked.txt"
    if not path.is_file():
        raise ValueError("Release source has no requirements-locked.txt to check the image inventory against")
    names = {re.sub(r"[-_.]+", "-", package).lower()
             for package, marker in re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==[^\s;\\]+([ \t]*;)?", path.read_text(encoding="utf-8"), re.MULTILINE)
             if not marker}
    if not names:
        raise ValueError("No pinned runtime packages found")
    return names


def sast_fingerprint(item):
    return hashlib.sha256(json.dumps({
        "path": Path(item["filename"]).as_posix().removeprefix("./"),
        "rule": item["test_id"], "code": item["code"],
    }, sort_keys=True).encode()).hexdigest()


def evaluate_sast(report, root=POLICY_ROOT, now=None):
    if report.get("errors") or not report.get("metrics") or "results" not in report:
        raise ValueError("SAST did not complete source analysis")
    now = now or datetime.now(timezone.utc)
    exceptions = {}
    for entry in read_json(root / "sast-exceptions.json"):
        expiry = datetime.fromisoformat(entry["expires"].replace("Z", "+00:00"))
        if (not entry.get("evidence") or not entry.get("reason") or expiry.tzinfo is None
                or expiry <= now or expiry - now > timedelta(days=90)):
            raise ValueError("SAST exception requires current evidence and at most 90 days")
        exceptions[entry["fingerprint"]] = entry
    return [f"{item['filename']}:{item['line_number']} {item['test_id']}"
            for item in report["results"] if item["issue_severity"] == "HIGH"
            and sast_fingerprint(item) not in exceptions]


def run_scanner(command, output):
    result = subprocess.run(command, check=False)
    if result.returncode not in (0, 1) or not output.is_file():
        raise ValueError(f"Scanner failed: {command[0]} (exit {result.returncode})")
    return read_json(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--osv", default="osv-scanner")
    parser.add_argument("--image-archive", type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    metadata = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    # Releases up to 2.12.0 keep their version in [tool.poetry].
    version = metadata.get("project", metadata["tool"]["poetry"])["version"]
    report_path = args.output / "sca.json"
    command = [args.osv, "scan", "image" if args.image_archive else "source",
               "--all-packages", "--all-vulns", "--format=json", f"--output-file={report_path.resolve()}",
               "--no-call-analysis=go", "--no-call-analysis=rust"]
    expected = None
    expected_names = None
    if args.image_archive:
        command += ["--licenses", "--archive", str(args.image_archive.resolve())]
        # The image installs requirements-locked.txt: a scan that inventoried no Python packages must not pass.
        expected_names = image_runtime_packages(repo)
    else:
        command += ["--licenses", f"--lockfile={repo / 'poetry.lock'}"]
        locked = tomllib.loads((repo / "poetry.lock").read_text(encoding="utf-8"))["package"]
        if any(p.get("source") for p in locked):
            raise ValueError("Only standard PyPI lockfile dependencies are approved")
        expected = {(p["name"], p["version"]) for p in locked}
    report = run_scanner(command, report_path)
    violations, count = evaluate_sca(report, version, expected=expected, expected_names=expected_names)
    build_count = 0
    if not args.image_archive:
        # Read the pins first: a tag without the build requirement files stops here with a clear message,
        # not with the scanner's error for a missing lockfile.
        build_pins = build_tool_pins(repo)
        build_report_path = args.output / "sca-build.json"
        build_command = [args.osv, "scan", "source", "--all-packages", "--all-vulns", "--format=json",
                         f"--output-file={build_report_path.resolve()}", "--no-call-analysis=go", "--no-call-analysis=rust",
                         *(f"--lockfile=requirements.txt:{repo / name}" for name in BUILD_REQUIREMENTS)]
        build_report = run_scanner(build_command, build_report_path)
        build_violations, build_count = evaluate_sca(build_report, version, expected=build_pins, licenses=False)
        violations += [f"build tool {violation}" for violation in build_violations]
        tracked = subprocess.check_output(["git", "-C", str(repo), "ls-files", "--", "*.py"], text=True).splitlines()
        sources = [str(repo / p) for p in tracked if not p.startswith("tests/")]
        if not sources:
            raise ValueError("No Python source selected")
        report_path = args.output / "sast.json"
        report = run_scanner([sys.executable, "-m", "bandit", "--ignore-nosec", "-f", "json",
                              "-o", str(report_path.resolve()), *sources], report_path)
        for item in report["results"]:
            item["filename"] = Path(item["filename"]).relative_to(repo).as_posix()
        violations += evaluate_sast(report)
    (args.output / "policy-result.json").write_text(json.dumps({
        "version": version, "packages": count, "build_tool_packages": build_count, "violations": violations,
    }, indent=2) + "\n", encoding="utf-8")
    if violations:
        raise ValueError("Security policy violations:\n" + "\n".join(violations))
    print(f"Security policy passed: {count} packages and {build_count} build tool packages; no blocking findings")


if __name__ == "__main__":
    main()
