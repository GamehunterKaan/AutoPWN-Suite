### Functional changes

- The Docker image can be built again. Alpine replaced the pinned versions of musl and SQLite, so the build of `main`
  failed; the image now has `musl` and `musl-utils` 1.2.6-r9 and `sqlite-libs` 3.54.1-r2. The base image and the other
  33 pinned packages were already current.

### Security changes

- The image gets Alpine's fixes for CVE-2026-154739 and CVE-2026-154740 in SQLite, and for OVE-20261229-0001 and more
  of CVE-2026-107891 in musl. Installations without Docker are not affected by this change.
