### Functional changes

- Change notes are written as one file per pull request in `changelog.d/`, and `scripts/collect_changelog.py` moves them
  into `CHANGELOG.md` at a release. Pull requests that edited the same lines of `CHANGELOG.md` conflicted after each merge.
- The macOS install smoke tests and the macOS binary build run on a push to `main` and at a release, not on pull requests,
  where most runs failed because GitHub had no free macOS arm64 runner. A new push to a pull request cancels its older run.

### Security changes

- No security impact: the release notes still need functional and security notes for the version, and the macOS binary
  is still built twice and compared before it is published.
