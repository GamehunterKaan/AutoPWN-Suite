# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""README.md is the PyPI project description, and PyPI cannot resolve relative paths, so every target must be absolute."""
import re
from pathlib import Path

README = Path(__file__).resolve().parents[2] / "README.md"
ABSOLUTE = ("https://", "http://", "#", "mailto:")


def test_readme_links_and_images_are_absolute():
    text = re.sub(r"```.*?```", "", README.read_text(encoding="utf-8"), flags=re.DOTALL)
    targets = re.findall(r"\]\(([^)\s]+)", text) + re.findall(r'(?:href|src)="([^"]+)"', text)
    relative = sorted({target for target in targets if not target.startswith(ABSOLUTE)})
    assert not relative, f"PyPI cannot resolve relative README targets: {relative}"


def anchors(text):
    """The anchors GitHub gives the headings of a page."""
    headings = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.DOTALL), re.MULTILINE)
    plain = [re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading) for heading in headings]
    return {re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-") for heading in plain}


def test_links_between_the_readme_and_the_guides_lead_somewhere():
    """The details moved from the README to docs/, so a renamed page or heading must not leave a dead link behind."""
    root = README.parent
    broken = []
    for page in (README, *sorted((root / "docs").glob("*.md"))):
        text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.DOTALL)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            target = target.removeprefix("https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/")
            base = root if page == README else page.parent
            if re.match(r"[a-z]+:", target):
                continue
            name, _, anchor = target.partition("#")
            linked = (base / name) if name else page
            if not linked.exists() or (anchor and linked.suffix == ".md" and anchor not in anchors(linked.read_text(encoding="utf-8"))):
                broken.append(f"{page.name}: {target}")
    assert not broken
