# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Archive reviewed tagged source and bind release assets to their digests."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

POLICY_ROOT = Path(__file__).resolve().parents[1] / ".security"


TAG = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")
IMAGE = re.compile(r"docker\.io/[a-z0-9]+(?:[._-][a-z0-9]+)*/autopwn-suite")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
OFFICIAL_IMAGE = "docker.io/gamehunterkaan/autopwn-suite"
REPOSITORY_URL = "https://github.com/GamehunterKaan/AutoPWN-Suite"
# Whether a stable release's Windows binary is Authenticode-signed; keep equal to publish-docker.yml.
STABLE_RELEASES_SIGNED = False
# SignPath Foundation asks for this attribution, and a link to the code signing policy, on every release page.
CODE_SIGNING_NOTES = (
    "### Code signing policy\n\n"
    "Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by "
    "[SignPath Foundation](https://signpath.org/). See the "
    f"[code signing policy]({REPOSITORY_URL}#code-signing-policy).\n")
UNSIGNED_NOTES = (
    "### Code signing policy\n\n"
    "The Windows binary of this release has no Authenticode signature: the project's SignPath Foundation certificate "
    "is not available yet. Verify the binary with the Sigstore-signed `SHA256SUMS`. See the "
    f"[code signing policy]({REPOSITORY_URL}#code-signing-policy).\n")
# GitHub's merge commit subject; the first line of the message body is the pull request title.
MERGED_PULL_REQUEST = re.compile(r"Merge pull request #([1-9][0-9]*) from ([^/\s]+)/(\S+)")
LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
# Standalone binaries: target name -> executable suffix.
BINARY_TARGETS = {"linux-amd64": "", "linux-arm64": "", "windows-amd64": ".exe", "macos-arm64": ""}


def image_index(tag, output):
    """Snapshot an existing public image without rebuilding or changing its tags."""
    if not TAG.fullmatch(tag):
        raise ValueError("Expected a version tag")
    repository = "gamehunterkaan/autopwn-suite"
    with urllib.request.urlopen(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:"
            + repository + ":pull", timeout=60) as response:
        token = json.load(response)["token"]
    request = urllib.request.Request(
        f"https://registry-1.docker.io/v2/{repository}/manifests/{tag[1:]}", headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json",
        })
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()
        digest = response.headers["Docker-Content-Digest"]
    if digest != "sha256:" + hashlib.sha256(data).hexdigest():
        raise ValueError("Registry index digest mismatch")
    index = json.loads(data)
    for arch in ("amd64", "arm64"):
        platform_digest(index, arch)
    (output / f"autopwn-suite-{tag}-image-index.json").write_bytes(data)
    return digest


def platform_digest(index, arch):
    if arch not in ("amd64", "arm64"):
        raise ValueError("Unsupported image architecture")
    matches = [m["digest"] for m in index["manifests"]
               if m.get("platform", {}).get("os") == "linux"
               and m["platform"].get("architecture") == arch]
    if len(matches) != 1 or not DIGEST.fullmatch(matches[0]):
        raise ValueError("Expected exactly one immutable image per architecture")
    return matches[0]


def backfill_record(repo, tag, output, arch, config_path):
    commit = release_commit(repo, tag)
    index_path = output / f"autopwn-suite-{tag}-image-index.json"
    digest = "sha256:" + hashlib.sha256(index_path.read_bytes()).hexdigest()
    child = platform_digest(json.loads(index_path.read_bytes()), arch)
    configurations = json.loads(config_path.read_text(encoding="utf-8"))
    if len(configurations) != 1:
        raise ValueError("Expected one inspected image")
    config = configurations[0]
    labels = config.get("Config", {}).get("Labels", {}) or {}
    if (config.get("Os") != "linux" or config.get("Architecture") != arch
            or labels.get("org.opencontainers.image.revision") != commit
            or labels.get("org.opencontainers.image.version") != tag[1:]
            or not {f"gamehunterkaan/autopwn-suite@{child}", f"{OFFICIAL_IMAGE}@{child}"}.intersection(config.get("RepoDigests", []))):
        raise ValueError("Existing image does not match the tagged source and platform digest")
    prefix = f"autopwn-suite-{tag}-linux-{arch}"
    report = json.loads((output / f"{prefix}-sca.json").read_text(encoding="utf-8"))
    policy = json.loads((output / f"{prefix}-policy.json").read_text(encoding="utf-8"))
    packages = [p for r in report["results"] for p in r["packages"]]
    if (not packages or policy.get("version") != tag[1:] or policy.get("packages") != len(packages)
            or not isinstance(policy.get("violations"), list)
            or not all(isinstance(v, str) for v in policy["violations"])):
        raise ValueError("Backfill requires a complete current scan and policy result")
    record = {"purpose": "authenticity_backfill", "source_commit": commit,
              "image": OFFICIAL_IMAGE, "index_digest": digest,
              "platform": f"linux/{arch}", "platform_digest": child,
              "recorded_at": datetime.now(timezone.utc).isoformat(),
              "policy_violations": policy["violations"],
              "security_clearance": False, "rebuilt": False}
    (output / f"{prefix}-backfill.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def release_commit(repo, tag, reviewed_ref="refs/remotes/origin/main"):
    if not TAG.fullmatch(tag):
        raise ValueError("Expected a version tag such as v2.6.0 or v2.6.1-rc.1")
    commit = git(repo, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor",
                    commit, reviewed_ref], check=True)
    source = git(repo, "show", f"{commit}:pyproject.toml")
    version = re.search(r'^version\s*=\s*"([^"]+)"', source, re.MULTILINE)
    if not version or version[1] != tag[1:]:
        raise ValueError("Release tag does not match the source package version")
    # Releases before 2.7.0 kept the runtime version in autopwn.py.
    for runtime_path in ("autopwn_suite/__init__.py", "autopwn.py"):
        try:
            runtime = git(repo, "show", f"{commit}:{runtime_path}")
            break
        except subprocess.CalledProcessError:
            continue
    else:
        raise ValueError("Release source has no runtime version file")
    runtime_versions = re.findall(r'^\s*__version__\s*=\s*"([^"]+)"', runtime, re.MULTILINE)
    if runtime_versions != [tag[1:]]:
        raise ValueError("Release tag does not match the runtime version")
    return commit


def check_release(tag, release):
    """The GitHub release is published, and marked as a pre-release exactly when its version has a pre-release part."""
    if release.get("draft") is not False:
        raise ValueError(f"The GitHub release {tag} is not published")
    if release.get("prerelease") is not ("-" in tag):
        # GitHub's latest release is what the updater offers to everyone on the release channel.
        wanted = "Tick" if "-" in tag else "Untick"
        raise ValueError(f"{wanted} 'Set as a pre-release' on the GitHub release {tag}, then re-run the failed jobs")


def merged_pull_requests(repo, revisions):
    """(number, login, title) of each pull request merged into main in `revisions`, oldest first.

    The login is the owner of the pull request's head branch, which is the author for a fork; branches
    in this repository belong to its owner, except Dependabot's.
    """
    log = git(repo, "log", "--first-parent", "--merges", "--reverse", "--format=%s%x00%b%x1e", revisions)
    merged = []
    for entry in log.split("\x1e"):
        subject, _, body = entry.strip().partition("\x00")
        match = MERGED_PULL_REQUEST.fullmatch(subject)
        if not match:
            continue
        login = "dependabot" if match[3].startswith("dependabot/") else match[2]
        title = next((line for line in body.splitlines() if line.strip()), "")
        if LOGIN.fullmatch(login) and title:
            merged.append((int(match[1]), login, title))
    return merged


def markdown_text(title):
    """A pull request title as inert Markdown: no HTML, no links and no mention that notifies anyone."""
    title = " ".join(title.split())
    title = re.sub(r"[&<>\[\]]", lambda char: {"&": "&amp;", "<": "&lt;", ">": "&gt;"}.get(char[0], "\\" + char[0]), title)
    # A code span closes only on a backtick run of its own length, so a longer fence than any run in the
    # title cannot be paired with a stray backtick there.
    fence = "`" * (max(map(len, re.findall("`+", title)), default=0) + 1)
    return re.sub(r"@[\w./-]+", lambda mention: f"{fence}{mention[0]}{fence}", title)


def contributors_notes(repo, tag, commit):
    """The Contributors section: who got what merged since the previous release, and who is new."""
    try:
        previous = git(repo, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "--exclude", "*-*", f"{commit}^")
    except subprocess.CalledProcessError:
        return ""
    merged = merged_pull_requests(repo, f"{previous}..{commit}") if TAG.fullmatch(previous) else []
    if not merged:
        return ""
    earlier = {login for _, login, _ in merged_pull_requests(repo, previous)}
    work, first = {}, {}
    for number, login, title in merged:
        work.setdefault(login, []).append(f"{markdown_text(title)} (#{number})")
        if login not in earlier:
            first.setdefault(login, number)
    lines = ["### Contributors", "", "Thank you to everyone who contributed to this release:", ""]
    lines += [f"- @{login}: {', '.join(items)}" for login, items in work.items()]
    if first:
        lines += ["", "### New contributors", ""]
        lines += [f"- @{login} made their first contribution in #{number}" for login, number in first.items()]
    lines += ["", f"**Full Changelog**: {REPOSITORY_URL}/compare/{previous}...{tag}"]
    return "\n".join(lines) + "\n"


def release_notes(changelog, tag, contributors=""):
    pattern = rf"^## \[{re.escape(tag[1:])}\][^\n]*\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, changelog, re.MULTILINE | re.DOTALL)
    if not match or not all(heading in match[1] for heading in
                            ("### Functional changes", "### Security changes")):
        raise ValueError("Changelog needs functional and security notes for this version")
    for heading in ("Functional changes", "Security changes"):
        section = re.search(rf"^### {heading}\s*\n(.*?)(?=^### |\Z)",
                            match[1], re.MULTILINE | re.DOTALL)
        if not section or not section[1].strip():
            raise ValueError("Changelog needs descriptive functional and security notes")
    notes = f"# AutoPWN Suite {tag}\n\n{match[1].strip()}\n"
    # A Contributors section written in the changelog wins over the generated one.
    if contributors and not re.search(r"^### Contributors", match[1], re.MULTILINE):
        notes += f"\n{contributors}"
    signed = STABLE_RELEASES_SIGNED or "-" in tag
    return notes + f"\n{CODE_SIGNING_NOTES if signed else UNSIGNED_NOTES}"


def prepare(repo, tag, output, changelog, reviewed_ref="refs/remotes/origin/main"):
    commit = release_commit(repo, tag, reviewed_ref)
    notes = release_notes(changelog.read_text(encoding="utf-8"), tag, contributors_notes(repo, tag, commit))
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Release staging directory must be empty")
    for extension in ("tar.gz", "zip"):
        destination = output / f"autopwn-suite-{tag}.{extension}"
        subprocess.run(["git", "-C", str(repo), "archive", f"--format={extension}",
                        f"--prefix=autopwn-suite-{tag}/", f"--output={destination.resolve()}",
                        commit], check=True)
    (output / "release-notes.md").write_text(notes, encoding="utf-8", newline="\n")
    index = json.loads((POLICY_ROOT / "vex/index.json").read_text(encoding="utf-8"))
    names = []
    for name in index["documents"]:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\.openvex\.json", name):
            raise ValueError("Invalid VEX filename")
        destination = f"autopwn-suite-{tag}-{name}"
        (output / destination).write_bytes((POLICY_ROOT / "vex" / name).read_bytes())
        names.append(destination)
    (output / f"autopwn-suite-{tag}-vex-index.json").write_text(
        json.dumps({"schema_version": 1, "documents": names}, indent=2) + "\n", encoding="utf-8")
    return commit


def binary_names(tag):
    return [f"autopwn-suite-{tag}-{target}{suffix}" for target, suffix in BINARY_TARGETS.items()]


def binary_sbom_names(tag):
    return [f"autopwn-suite-{tag}-binary-{target}.cdx.json" for target in BINARY_TARGETS]


def write_checksums(output, names):
    """SHA256SUMS in the format `sha256sum -c` reads, for files published next to it."""
    lines = []
    for name in sorted(names):
        path = output / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError("Unexpected or missing release staging assets")
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8", newline="\n")


def write_manifest(repo, tag, output, image, digest, reviewed_ref="refs/remotes/origin/main", *, backfill=False, binaries=False):
    if backfill and binaries:
        raise ValueError("Backfill never rebuilds standalone binaries")
    commit = release_commit(repo, tag, reviewed_ref)
    if not IMAGE.fullmatch(image) or not DIGEST.fullmatch(digest):
        raise ValueError("Expected an official Docker Hub image and a SHA-256 digest")
    names = [f"autopwn-suite-{tag}.tar.gz", f"autopwn-suite-{tag}.zip", "release-notes.md"]
    names += [f"autopwn-suite-{tag}-linux-{arch}.cdx.json" for arch in ("amd64", "arm64")]
    vex_index = f"autopwn-suite-{tag}-vex-index.json"
    index = json.loads((output / vex_index).read_text(encoding="utf-8"))
    for name in index["documents"]:
        if not re.fullmatch(rf"autopwn-suite-{re.escape(tag)}-[a-zA-Z0-9][a-zA-Z0-9._-]*\.openvex\.json", name):
            raise ValueError("Invalid versioned VEX filename")
    names += [vex_index, *index["documents"]]
    if binaries:
        names += [*binary_names(tag), *binary_sbom_names(tag), "SHA256SUMS"]
        if not all((output / name).is_file() for name in binary_sbom_names(tag)):
            raise ValueError("Unexpected or missing release staging assets")
        write_checksums(output, binary_names(tag))
    records = []
    if backfill:
        if image != OFFICIAL_IMAGE:
            raise ValueError("Backfill only supports the existing official image")
        index_name = f"autopwn-suite-{tag}-image-index.json"
        raw_index = (output / index_name).read_bytes()
        if "sha256:" + hashlib.sha256(raw_index).hexdigest() != digest:
            raise ValueError("Backfill image index digest mismatch")
        names.append(index_name)
        for arch in ("amd64", "arm64"):
            prefix = f"autopwn-suite-{tag}-linux-{arch}"
            names += [f"{prefix}-sca.json", f"{prefix}-policy.json", f"{prefix}-backfill.json"]
            record = json.loads((output / f"{prefix}-backfill.json").read_text(encoding="utf-8"))
            policy = json.loads((output / f"{prefix}-policy.json").read_text(encoding="utf-8"))
            if (record.get("purpose") != "authenticity_backfill" or record.get("source_commit") != commit
                    or record.get("image") != image or record.get("index_digest") != digest
                    or record.get("platform") != f"linux/{arch}"
                    or record.get("platform_digest") != platform_digest(json.loads(raw_index), arch)
                    or record.get("security_clearance") is not False or record.get("rebuilt") is not False
                    or record.get("policy_violations") != policy.get("violations")):
                raise ValueError("Backfill record does not bind the assessed original image")
            records.append(record)
    if set(p.name for p in output.iterdir()) != set(names):
        raise ValueError("Unexpected or missing release staging assets")
    for arch in ("amd64", "arm64"):
        sbom = json.loads((output / f"autopwn-suite-{tag}-linux-{arch}.cdx.json").read_text(encoding="utf-8"))
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise ValueError("Every image architecture requires a nonempty CycloneDX SBOM")
        package_names = {component.get("name") for component in sbom["components"]}
        if not {"nmap", "requests"}.issubset(package_names):
            raise ValueError("Image SBOM must include native and Python runtime dependencies")
    if binaries:
        for name in binary_sbom_names(tag):
            sbom = json.loads((output / name).read_text(encoding="utf-8"))
            if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
                raise ValueError("Every standalone binary requires a nonempty CycloneDX SBOM")
            package_names = {str(component.get("name")).lower() for component in sbom["components"]}
            if not {"flask", "requests", "cpython"}.issubset(package_names):
                raise ValueError("Binary SBOMs must include the bundled Python runtime dependencies and interpreter")
    assets = []
    for name in names:
        path = output / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Release assets must be regular files")
        assets.append({"name": name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    manifest = {"schema_version": 1, "release": tag, "source_commit": commit,
                "assets": assets, "container": {"image": image, "digest": digest}}
    if backfill:
        manifest["publication"] = {"purpose": "authenticity_backfill", "security_clearance": False,
                                   "rebuilt": False, "platforms": records}
    standalone = [*binary_names(tag), "SHA256SUMS"] if binaries else []
    manifest["assets"], manifest["supporting_archive"] = bundle_supporting(output, tag, assets, standalone)
    (output / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def bundle_supporting(output, tag, assets, standalone=()):
    """Keep source downloads (and any other standalone files) separate; bind every supporting file in one ZIP."""
    sources = {f"autopwn-suite-{tag}.tar.gz", f"autopwn-suite-{tag}.zip", *standalone}
    supporting = sorted((asset for asset in assets if asset["name"] not in sources),
                        key=lambda asset: asset["name"])
    name = f"autopwn-suite-{tag}-security.zip"
    destination = output / name
    with zipfile.ZipFile(destination, "x") as archive:
        for asset in supporting:
            info = zipfile.ZipInfo(asset["name"], date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, (output / asset["name"]).read_bytes())
    # Verify the completed bundle before removing the separate staging copies.
    with zipfile.ZipFile(destination) as archive:
        for asset in supporting:
            if hashlib.sha256(archive.read(asset["name"])).hexdigest() != asset["sha256"]:
                raise ValueError("Supporting archive hash mismatch")
    published = [asset for asset in assets if asset["name"] in sources]
    published.append({"name": name, "sha256": hashlib.sha256(destination.read_bytes()).hexdigest()})
    for asset in supporting:
        (output / asset["name"]).unlink()
    return published, {"name": name, "files": supporting}


def pypi_files(tag):
    """File names `python -m build` writes for a tag: they carry the PEP 440 form of the version (v2.8.0-rc.1 builds 2.8.0rc1)."""
    if not TAG.fullmatch(tag):
        raise ValueError("Expected a version tag")
    # Only the PyPI build job has `packaging`; release validation runs on the runner's bare interpreter.
    from packaging.version import Version
    version = Version(tag[1:])
    return [f"autopwn_suite-{version}-py3-none-any.whl", f"autopwn_suite-{version}.tar.gz"]


def check_pypi_dist(tag, output):
    """The build directory holds exactly the wheel and the source distribution of this release."""
    expected = pypi_files(tag)
    if sorted(path.name for path in output.iterdir()) != sorted(expected):
        raise ValueError("Unexpected or missing PyPI distribution files")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "check-release", "manifest", "image-index", "platform-digest", "backfill-record", "pypi-dist"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--changelog", type=Path, default=Path("CHANGELOG.md"))
    parser.add_argument("--image")
    parser.add_argument("--digest")
    parser.add_argument("--arch", choices=("amd64", "arm64"))
    parser.add_argument("--image-config", type=Path)
    parser.add_argument("--backfill", action="store_true")
    parser.add_argument("--binaries", action="store_true", help="bind the standalone binaries, their checksums and SBOM")
    args = parser.parse_args()
    if not TAG.fullmatch(args.tag):
        parser.error("Expected a version tag such as v2.6.0")
    if args.mode == "check-release":
        check_release(args.tag, json.load(sys.stdin))
        return
    if not args.output:
        parser.error(f"{args.mode} requires --output")
    if args.mode == "prepare":
        print(prepare(args.repo, args.tag, args.output, args.changelog))
    elif args.mode == "image-index":
        print(image_index(args.tag, args.output))
    elif args.mode == "platform-digest":
        if not args.arch:
            parser.error("platform-digest requires --arch")
        print(platform_digest(json.loads((args.output / f"autopwn-suite-{args.tag}-image-index.json").read_bytes()), args.arch))
    elif args.mode == "backfill-record":
        if not args.arch or not args.image_config:
            parser.error("backfill-record requires --arch and --image-config")
        backfill_record(args.repo, args.tag, args.output, args.arch, args.image_config)
    elif args.mode == "pypi-dist":
        print("\n".join(check_pypi_dist(args.tag, args.output)))
    else:
        if not args.image or not args.digest:
            parser.error("manifest requires --image and --digest")
        write_manifest(args.repo, args.tag, args.output, args.image, args.digest, backfill=args.backfill, binaries=args.binaries)


if __name__ == "__main__":
    main()
