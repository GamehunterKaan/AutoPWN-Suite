### Functional changes

- Release: both release workflows stop in their first job when a version such as `2.13.0-rc.1` is not marked as a
  pre-release on GitHub, or a stable one is. GitHub named such a release candidate the latest release, and
  `--check-update` offered it to everyone (#191).
- Release: re-running the failed jobs of an older release no longer moves Docker's `latest` tag back to it. Which release
  is the latest is asked right before the tags are set. The AUR package is never replaced by an older version (#192).

### Security changes

- An installation that follows Docker's `latest` tag or the AUR is not taken back to a release without the newer fixes
  (#192). The job that pushes the image can now read the repository, and still not write to it.
