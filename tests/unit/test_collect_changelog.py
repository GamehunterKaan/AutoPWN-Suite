# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Change notes in changelog.d/ must reach the release's changelog section complete."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("collect_changelog", ROOT / "scripts/collect_changelog.py")
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

OLD = "## [1.0.0] - 2026-01-01\n\n### Functional changes\n\n- Old.\n\n### Security changes\n\n- Old.\n"


def note(name):
    return f"### Functional changes\n\n- {name} works\n  as said.\n\n### Security changes\n\n- {name} is safe.\n"


@pytest.fixture
def root(tmp_path):
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d/README.md").write_text("# Change notes\n", encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n\n" + OLD, encoding="utf-8")
    return tmp_path


def test_notes_in_the_repository_are_well_formed():
    """Catch a malformed note in its pull request, not at the release."""
    for path in changelog.fragments(ROOT):
        changelog.parse(path.read_text(encoding="utf-8"), path.name)


def test_notes_become_the_release_section(root):
    for name in ("b", "a"):
        (root / f"changelog.d/{name}.md").write_text(note(name), encoding="utf-8")
    changelog.collect(root, "1.1.0", "2026-02-01")
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == (
        "# Changelog\n\n## [1.1.0] - 2026-02-01\n\n"
        "### Functional changes\n\n- a works\n  as said.\n- b works\n  as said.\n\n"
        "### Security changes\n\n- a is safe.\n- b is safe.\n\n" + OLD)
    assert [path.name for path in (root / "changelog.d").iterdir()] == ["README.md"]


def test_unreleased_section_is_renamed_and_kept_first(root):
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n" + note("z") + "\n" + OLD, encoding="utf-8")
    (root / "changelog.d/a.md").write_text(note("a"), encoding="utf-8")
    changelog.collect(root, "1.1.0", "2026-02-01")
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "Unreleased" not in text
    assert text.endswith("- z is safe.\n- a is safe.\n\n" + OLD)


@pytest.mark.parametrize("text", [
    "",
    "- No headings.\n",
    "### Functional changes\n\n- Only one.\n",
    "### Functional changes\n\n### Security changes\n\n- Empty first.\n",
    "Lost text\n" + note("a"),
    note("a") + "\n### Contributors\n\n- Lost.\n",
])
def test_malformed_note_changes_nothing(root, text):
    (root / "changelog.d/a.md").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="a.md needs"):
        changelog.collect(root, "1.1.0", "2026-02-01")
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == "# Changelog\n\n" + OLD
    assert (root / "changelog.d/a.md").exists()


def test_refuses_a_released_version_and_an_empty_release(root):
    with pytest.raises(ValueError, match="already has"):
        changelog.collect(root, "1.0.0", "2026-02-01")
    with pytest.raises(ValueError, match="no change notes"):
        changelog.collect(root, "1.1.0", "2026-02-01")
