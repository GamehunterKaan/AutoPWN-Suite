### Functional changes

- Packaging: `pyproject.toml` declares the project's metadata in the standard `[project]` table, so Poetry 2.5.1 no longer
  warns about deprecated fields. The locked versions, the `autopwn-suite` command and the `update` extra stay the same;
  the package names its license as `License-Expression: Apache-2.0` instead of a classifier (#117).

### Security changes

- No security impact: the same dependencies with the same constraints are installed (#117).
