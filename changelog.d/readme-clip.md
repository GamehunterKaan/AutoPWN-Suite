### Functional changes

- The README, which is also the project page on PyPI, shows a short silent clip of a scan in place of the banner: the
  hosts that answer, the known vulnerabilities of one service, and the dashboard.
- The source archives of a release and the Docker image no longer contain `images/`, which only the documentation shows.
  The dashboard guide loads its screenshots from GitHub.

### Security changes

- No security impact: only images are left out of the archives and the Docker image; no code or dependency change.
