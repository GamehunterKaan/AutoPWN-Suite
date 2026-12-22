# SPDX-FileCopyrightText: 2026 AutoPWN Suite contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Regression tests for the Poetry test workflow cache."""

from pathlib import Path


def test_poetry_virtualenv_is_cached_from_project_directory() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "poetry-tests.yml"
    ).read_text(encoding="utf-8")

    assert "id: setup-python" in workflow
    assert "virtualenvs-in-project: true" in workflow
    assert "path: .venv" in workflow
    assert "steps.setup-python.outputs.python-version" in workflow
    assert workflow.index("virtualenvs-in-project: true") < workflow.index(
        "actions/cache@"
    )
