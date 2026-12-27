### Functional changes

- CI: the pinned GitHub Actions are updated: CodeQL 4.39.7, the PyPI publish action 1.14.3, Scorecard 2.6.0 and the Cosign
  installer 4.1.4. Releases are still signed with Cosign 3.0.6. Scorecard versions before 2.5.0 stop working, because the
  registry of their image was retired (#247).

### Security changes

- The CodeQL action fixes GHSA-r4rr-x8p7-qv2x, which could expose tokens that are passed to its `init` step; no workflow
  here passes one. The PyPI publish action fixes GHSA-5xjx-3w67-w9x9 and checks the hashes of its own dependencies (#247).
