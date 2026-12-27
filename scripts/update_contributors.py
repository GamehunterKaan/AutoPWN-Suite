#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Regenerate the Thanks section of README.md from GitHub's contributor list, most commits first.

scripts/collect_changelog.py runs this for every release. It needs the GitHub CLI, signed in.

Usage:
    python scripts/update_contributors.py
"""

import html
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "GamehunterKaan/AutoPWN-Suite"
SECTION = re.compile(r"(<!-- contributors:start[^\n]*-->\n).*?(<!-- contributors:end -->)", re.DOTALL)
LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
COLUMNS = 6


def gh(*args):
    result = subprocess.run(["gh", "api", *args], capture_output=True, check=True)
    return json.loads(result.stdout.decode("utf-8"))


def contributors():
    """(login, account id, display name) of everyone GitHub lists, in its order: by commits. Bots are left out."""
    pages = gh("--paginate", "--slurp", f"repos/{REPOSITORY}/contributors?per_page=100")
    people = [person for page in pages for person in page
              if person["type"] == "User" and LOGIN.fullmatch(person["login"])]
    query = " ".join(f'u{n}: user(login: "{person["login"]}") {{ name }}' for n, person in enumerate(people))
    names = gh("graphql", "-f", f"query=query {{ {query} }}")["data"]
    return [(person["login"], int(person["id"]), names[f"u{n}"]["name"] or person["login"]) for n, person in enumerate(people)]


def table(people):
    """An HTML table, which GitHub and PyPI both render; the names are what people typed into their profiles."""
    cells = []
    for login, number, name in people:
        name = " ".join("".join(char if char.isprintable() else " " for char in name).split())
        # Somebody has a script tag as their name: harmless once escaped, but nothing to publish.
        name = html.escape(login if not name or "<" in name or ">" in name else name)
        cells.append(f'    <td align="center" valign="top" width="{100 // COLUMNS}%"><a href="https://github.com/{login}">'
                     f'<img src="https://avatars.githubusercontent.com/u/{number}?s=128" width="64" height="64" alt=""><br>'
                     f"<sub><b>{name}</b></sub></a></td>\n")
    rows = ["  <tr>\n" + "".join(cells[at:at + COLUMNS]) + "  </tr>\n" for at in range(0, len(cells), COLUMNS)]
    return "<table>\n" + "".join(rows) + "</table>\n"


def update(readme, people):
    text = readme.read_text(encoding="utf-8")
    if not people or len(SECTION.findall(text)) != 1:
        raise ValueError(f"{readme.name} needs exactly one contributors section, and GitHub at least one contributor")
    text = SECTION.sub(lambda match: match[1] + table(people) + match[2], text)
    readme.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    update(ROOT / "README.md", contributors())
