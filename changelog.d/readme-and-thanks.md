### Functional changes

- Documentation: the README is a short overview. Its reference text moved unchanged to new pages in `docs/`:
  `INSTALLATION.md`, `DASHBOARD.md`, `WEB_CHECKS.md`, `VULNERABILITY_DATA.md` and `UPDATING.md`.
- The README ends with a Thanks section that shows every contributor with their picture and name, most commits first.
  `scripts/collect_changelog.py` regenerates it from GitHub's contributor list for each release.

### Security changes

- No security impact: only documentation changes. The names in the Thanks section are escaped, a name with markup in it is
  replaced by the login, and the pictures come from GitHub.
