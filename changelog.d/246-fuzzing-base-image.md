### Functional changes

- CI: the fuzzing builds use the current `v1` base image of OSS-Fuzz (#246).

### Security changes

- No security impact: the image only builds the fuzz targets in CI and is not part of a release (#246).
