#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Refresh the digest-pinned base image and the pinned Alpine packages in the Dockerfile.

Policy: the Dockerfile pins ``BASE_IMAGE`` as ``<tag>@sha256:<index digest>`` and
``ALPINE_PACKAGES`` as the exact version of every Alpine package in the image,
those of the base image included, because it is rebuilt less often than Alpine
fixes packages. Run this script (and review the diff) in each release pull request and
whenever security updates should be picked up; builds never float. Alpine deletes
a package version once a newer one replaces it, so an outdated pin fails the build.

The digest is the multi-architecture image index digest from Docker Hub, and the
script refuses to write it unless the index lists linux/amd64 and linux/arm64.

Usage:
    python scripts/update_base_image.py                 # same tag, new digest + current packages
    python scripts/update_base_image.py --tag python:3.13-alpine3.25
    python scripts/update_base_image.py --dry-run
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"
BASE_RE = re.compile(r"^ARG BASE_IMAGE=(?P<tag>[^@\s]+)(?:@(?P<digest>sha256:[0-9a-f]{64}))?$", re.M)
PACKAGES_RE = re.compile(r'^ARG ALPINE_PACKAGES="(?P<pins>[^"]+)"$', re.M)
DATE_RE = re.compile(r"^# Pins updated: \d{4}-\d{2}-\d{2}$", re.M)
INDEX_TYPES = ",".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    )
)
REQUIRED_PLATFORMS = {("linux", "amd64"), ("linux", "arm64")}


def _get(url: str, headers: dict[str, str]):
    request = urllib.request.Request(url, headers=headers)
    return urllib.request.urlopen(request, timeout=60)  # noqa: S310 - fixed https URLs


def resolve_digest(tag: str) -> str:
    """Return the verified multi-arch index digest for a Docker Hub library tag."""
    repository, _, version = tag.partition(":")
    if not version or "/" in repository:
        raise SystemExit(f"Expected a Docker Hub official image tag like python:3.13-slim, got {tag!r}")
    token_url = (
        "https://auth.docker.io/token?service=registry.docker.io"
        f"&scope=repository:library/{repository}:pull"
    )
    with _get(token_url, {}) as response:
        token = json.load(response)["token"]
    headers = {"Authorization": f"Bearer {token}", "Accept": INDEX_TYPES}
    url = f"https://registry-1.docker.io/v2/library/{repository}/manifests/{version}"
    with _get(url, headers) as response:
        digest = response.headers["Docker-Content-Digest"]
        index = json.load(response)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
        raise SystemExit(f"Registry returned an unexpected digest: {digest!r}")
    platforms = {
        (m["platform"]["os"], m["platform"]["architecture"])
        for m in index.get("manifests", [])
        if "platform" in m
    }
    missing = REQUIRED_PLATFORMS - platforms
    if missing:
        raise SystemExit(f"{tag} index lacks required platforms: {sorted(missing)}")
    return digest


def package_versions(index: str, names: list[str]) -> dict[str, str]:
    """The version of each named package in the text of an APKINDEX."""
    versions = dict(re.findall(r"^P:(\S+)\nV:(\S+)$", index, re.M))
    missing = [name for name in names if name not in versions]
    if missing:
        raise SystemExit(f"Alpine no longer has {', '.join(missing)}: correct ALPINE_PACKAGES by hand")
    return {name: versions[name] for name in names}


def package_pins(tag: str, names: list[str]) -> str:
    release = re.search(r"-alpine(\d+\.\d+)$", tag)
    if not release:
        raise SystemExit(f"Expected a tag that names its Alpine release like python:3.13-alpine3.25, got {tag!r}")
    pins = []
    for arch in ("x86_64", "aarch64"):
        url = f"https://dl-cdn.alpinelinux.org/alpine/v{release[1]}/main/{arch}/APKINDEX.tar.gz"
        with _get(url, {}) as response, tarfile.open(fileobj=io.BytesIO(response.read())) as archive:
            pins.append(package_versions(archive.extractfile("APKINDEX").read().decode("utf-8"), names))
    if pins[0] != pins[1]:
        raise SystemExit("Alpine has different package versions for amd64 and arm64 right now; try again later")
    return " ".join(f"{name}={version}" for name, version in pins[0].items())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="image tag to pin (default: the tag already in the Dockerfile)")
    parser.add_argument("--dockerfile", type=Path, default=DOCKERFILE)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    text = args.dockerfile.read_text(encoding="utf-8")
    base = BASE_RE.search(text)
    pins = PACKAGES_RE.search(text)
    if not base or not pins or not DATE_RE.search(text):
        raise SystemExit("Dockerfile lacks the expected ARG BASE_IMAGE / ARG ALPINE_PACKAGES / Pins updated lines")

    tag = args.tag or base.group("tag")
    digest = resolve_digest(tag)
    packages = package_pins(tag, [pin.partition("=")[0] for pin in pins.group("pins").split()])
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()

    text = BASE_RE.sub(lambda _m: f"ARG BASE_IMAGE={tag}@{digest}", text, count=1)
    text = PACKAGES_RE.sub(lambda _m: f'ARG ALPINE_PACKAGES="{packages}"', text, count=1)
    text = DATE_RE.sub(f"# Pins updated: {today}", text, count=1)
    print(f"BASE_IMAGE={tag}@{digest}\nALPINE_PACKAGES={packages}")
    if not args.dry_run:
        args.dockerfile.write_bytes(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
