# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Pins that Dependabot does not cover get a reminder, and the ones it covers are configured."""

import importlib.util
import re
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_pinned_inputs", ROOT / "scripts/check_pinned_inputs.py")
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)


def test_the_repository_pins_carry_a_date_and_fail_once_they_are_too_old(capsys):
    dates = {what: date.fromisoformat(stamp) for what, stamp, _ in pins.pinned_inputs(ROOT)}
    assert len(dates) == 2
    limit = timedelta(days=pins.MAX_AGE_DAYS)
    assert pins.main(ROOT, min(dates.values()) + limit) == 0
    assert capsys.readouterr().out == ""
    assert pins.main(ROOT, max(dates.values()) + limit + timedelta(days=1)) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2 and all(line.startswith("::error::") for line in lines)
    assert "update_base_image.py" in lines[0] and "build-python.json" in lines[1]


def test_dependabot_covers_the_actions_and_leaves_the_paired_dockerfile_pins_alone():
    config = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    entries = re.findall(r"package-ecosystem: (\S+)\n\s+directory: (\S+)", config)
    assert entries == [("github-actions", "/"), ("docker", "/.clusterfuzzlite")]
    # Dependabot needs the tag to look for a newer digest.
    fuzz = (ROOT / ".clusterfuzzlite/Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM \S+:v1@sha256:[0-9a-f]{64}$", fuzz, re.MULTILINE)
