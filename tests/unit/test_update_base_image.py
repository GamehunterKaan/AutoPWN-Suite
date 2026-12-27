# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""scripts/update_base_image.py refreshes the pins that are in the Dockerfile, at one version for both architectures."""

import importlib.util
import io
import re
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("update_base_image", ROOT / "scripts/update_base_image.py")
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)

INDEX = """C:Q1abc=
P:nmap
V:7.992-r0
D:so:libpcap.so.1

C:Q1def=
P:busybox
V:1.38.0-r13

C:Q1ghi=
P:unrelated
V:1-r0
"""


def test_only_the_named_packages_are_pinned_and_a_missing_one_is_refused():
    assert update.package_versions(INDEX, ["busybox", "nmap"]) == {"busybox": "1.38.0-r13", "nmap": "7.992-r0"}
    with pytest.raises(SystemExit, match="no longer has libpcap"):
        update.package_versions(INDEX, ["nmap", "libpcap"])


def _archive(text):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        info = tarfile.TarInfo("APKINDEX")
        info.size = len(text.encode())
        archive.addfile(info, io.BytesIO(text.encode()))
    return io.BytesIO(data.getvalue())


def test_a_run_rewrites_the_pins_of_the_dockerfile(monkeypatch, tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(re.sub('ARG ALPINE_PACKAGES="[^"]+"', 'ARG ALPINE_PACKAGES="busybox=1-r0 nmap=1-r0"',
                                 (ROOT / "Dockerfile").read_text(encoding="utf-8")), encoding="utf-8")
    digest = "sha256:" + "a" * 64
    urls = []
    monkeypatch.setattr(update, "resolve_digest", lambda tag: digest)
    monkeypatch.setattr(update, "_get", lambda url, headers: urls.append(url) or _archive(INDEX))
    assert update.main(["--dockerfile", str(dockerfile), "--tag", "python:3.13-alpine3.25"]) == 0
    text = dockerfile.read_text(encoding="utf-8")
    assert f"ARG BASE_IMAGE=python:3.13-alpine3.25@{digest}\n" in text
    assert 'ARG ALPINE_PACKAGES="busybox=1.38.0-r13 nmap=7.992-r0"\n' in text
    assert [url.split("/")[-2] for url in urls] == ["x86_64", "aarch64"] and all("/v3.25/" in url for url in urls)


def test_different_versions_per_architecture_and_a_tag_without_an_alpine_release_are_refused(monkeypatch):
    monkeypatch.setattr(update, "_get", lambda url, headers: _archive(INDEX.replace("7.992", "7.993") if "aarch64" in url else INDEX))
    with pytest.raises(SystemExit, match="different package versions"):
        update.package_pins("python:3.13-alpine3.25", ["nmap"])
    with pytest.raises(SystemExit, match="names its Alpine release"):
        update.package_pins("python:3.13-alpine", ["nmap"])
