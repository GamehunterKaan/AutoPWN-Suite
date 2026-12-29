# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The README's Thanks section is generated from GitHub's contributor list, in its order, with names as inert text."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("update_contributors", ROOT / "scripts/update_contributors.py")
thanks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(thanks)


def test_people_keep_githubs_order_and_bots_are_left_out(monkeypatch):
    def answer(*args):
        if args[0] == "graphql":
            assert args[2] == 'query=query { u0: user(login: "most") { name } u1: user(login: "fewer") { name } }'
            return {"data": {"u0": {"name": "Most Commits"}, "u1": {"name": None}}}
        return [[{"type": "User", "login": "most", "id": 1}, {"type": "Bot", "login": "dependabot[bot]", "id": 2}],
                [{"type": "User", "login": "fewer", "id": 3}]]
    monkeypatch.setattr(thanks, "gh", answer)
    assert thanks.contributors() == [("most", 1, "Most Commits"), ("fewer", 3, "fewer")]


def test_a_name_cannot_add_markup_lines_or_hidden_characters():
    text = thanks.table([("someone", 7, "A\n\n# \u202e& \"B\""), ("blank", 8, "\u200b "), ("script", 9, "\"><script src=//x.test>")])
    assert "<b>A # &amp; &quot;B&quot;</b>" in text and "<b>blank</b>" in text and "<b>script</b>" in text
    assert text.count("<img") == 3 and "\n\n" not in text and "x.test" not in text
    assert 'href="https://github.com/someone"' in text and "https://avatars.githubusercontent.com/u/7?s=128" in text


def test_only_the_section_between_the_markers_is_replaced(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("before\n<!-- contributors:start (x) -->\nold\n<!-- contributors:end -->\nafter\n", encoding="utf-8")
    people = [(f"user{n}", n, f"User {n}") for n in range(thanks.COLUMNS + 1)]
    thanks.update(readme, people)
    thanks.update(readme, people)
    text = readme.read_text(encoding="utf-8")
    assert text == f"before\n<!-- contributors:start (x) -->\n{thanks.table(people)}<!-- contributors:end -->\nafter\n"
    assert text.count("<tr>") == 2
    with pytest.raises(ValueError, match="at least one contributor"):
        thanks.update(readme, [])
    readme.write_text("no markers\n", encoding="utf-8")
    with pytest.raises(ValueError, match="exactly one contributors section"):
        thanks.update(readme, people)


def test_the_readme_ends_with_the_generated_section_and_a_release_regenerates_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = thanks.SECTION.search(readme)
    assert section and not readme[section.end():].strip()
    assert "## Thanks" in readme and section[0].count("<td ") > 20
    release = (ROOT / "scripts/collect_changelog.py").read_text(encoding="utf-8")
    assert 'update_contributors.update(ROOT / "README.md", people)' in release
