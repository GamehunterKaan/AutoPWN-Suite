### Functional changes

- CI: install smoke jobs on `main` and `dev` that GitHub ended without starting them, for lack of a macOS runner, are
  rerun every hour for a day after the push. A run with a real failure is not rerun.

### Security changes

- `retry-missing-runners.yml` holds `actions: write` in its one job. It runs from `main` only, checks out no code, holds
  no secret and reads only the state of runs and jobs from the GitHub API.
