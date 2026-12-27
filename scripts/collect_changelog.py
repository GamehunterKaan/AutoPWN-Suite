#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Move the change notes in changelog.d/ into CHANGELOG.md for a release, and refresh the README's Thanks section
and the pins of the container image.

Usage:
    python scripts/collect_changelog.py 2.12.0 2027-01-15
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADINGS = ["Functional changes", "Security changes"]


def fragments(root):
    return sorted(path for path in (root / "changelog.d").glob("*.md") if path.name != "README.md")


def parse(text, source):
    """Return the text of each section; anything outside the two sections would be lost, so refuse it."""
    before, *parts = re.split(r"^#+ +(.*?)[ \t]*\n", text + "\n", flags=re.MULTILINE)
    sections = [part.strip() for part in parts[1::2]]
    if before.strip() or parts[::2] != HEADINGS or not all(sections):
        raise ValueError(f"{source} needs exactly a '### Functional changes' and a '### Security changes' section, with text")
    return sections


def collect(root, version, date):
    changelog = root / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    if f"## [{version}]" in text:
        raise ValueError(f"CHANGELOG.md already has a section for {version}")
    files = fragments(root)
    notes = [parse(path.read_text(encoding="utf-8"), path.name) for path in files]
    # Notes written straight into CHANGELOG.md come first.
    unreleased = re.search(r"^## \[Unreleased\][^\n]*\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if unreleased:
        notes.insert(0, parse(unreleased[1], "The Unreleased section"))
        start, end = unreleased.span()
    else:
        start = end = re.search(r"^## ", text, re.MULTILINE).start()
    if not notes:
        raise ValueError("There are no change notes to release")
    section = f"## [{version}] - {date}\n\n"
    for heading, entries in zip(HEADINGS, zip(*notes, strict=True), strict=True):
        section += f"### {heading}\n\n" + "\n".join(entries) + "\n\n"
    changelog.write_text(text[:start] + section + text[end:], encoding="utf-8", newline="\n")
    for path in files:
        path.unlink()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    import update_base_image
    import update_contributors
    # Asked first, so that a failed request changes no file.
    people = update_contributors.contributors()
    update_base_image.main([])
    collect(ROOT, *sys.argv[1:])
    update_contributors.update(ROOT / "README.md", people)
