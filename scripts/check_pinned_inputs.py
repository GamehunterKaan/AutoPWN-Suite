#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Fail when a build input that Dependabot does not cover has been pinned for too long. Both pins carry their date."""

import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_AGE_DAYS = 90


def pinned_inputs(root):
    """(what, date of the pin as YYYYMMDD, how to update it) of each input."""
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    pinned = re.search(r"^# Pins updated: (\d{4}-\d{2}-\d{2})$", dockerfile, re.MULTILINE)
    if not pinned:
        raise ValueError("Dockerfile has no \"Pins updated\" line")
    release = json.loads((root / "packaging/build-python.json").read_text(encoding="utf-8"))["release"]
    return [
        ("Container base image and Alpine packages (Dockerfile)", pinned[1].replace("-", ""), "run python scripts/update_base_image.py"),
        ("Interpreter of the standalone binaries (packaging/build-python.json)", release,
         "take the newest python-build-standalone release, with the SHA-256 of each archive"),
    ]


def outdated(root, today):
    lines = []
    for what, stamp, update in pinned_inputs(root):
        age = (today - datetime.strptime(stamp, "%Y%m%d").date()).days
        if age > MAX_AGE_DAYS:
            lines.append(f"{what} is {age} days old: {update}.")
    return lines


def main(root=ROOT, today: date | None = None):
    lines = outdated(root, today or datetime.now(timezone.utc).date())
    for line in lines:
        print(f"::error::{line}")
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main())
