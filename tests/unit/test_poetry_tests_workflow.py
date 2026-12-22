"""Regression tests for the Poetry test workflow cache."""

from pathlib import Path


def test_poetry_virtualenvs_directory_is_cached() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "poetry-tests.yml"
    ).read_text(encoding="utf-8")

    assert "~/.cache/pypoetry/virtualenvs" in workflow
    assert "path: .venv" not in workflow
    assert "virtualenvs-in-project" not in workflow
