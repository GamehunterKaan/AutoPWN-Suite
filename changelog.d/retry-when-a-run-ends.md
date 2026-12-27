### Functional changes

- CI: install smoke jobs on `main` and `dev` that got no macOS runner are rerun as soon as their run ends, up to 40
  attempts within a day. GitHub started the hourly schedule only every 4 to 8 hours, so it is now only a backup.
- Release: a release whose macOS binary got no runner is resumed the same way. The Docker image and the downloads of
  2.12.0 waited until its run was rerun by hand.

### Security changes

- `retry-missing-runners.yml` can now rerun jobs of the newest release that never started. It keeps `actions: write` in its
  one job, checks out no code and holds no secret; the release jobs run the tagged workflow, as in a rerun by hand. A
  release with a real failure is not rerun, nor an older one, which would move Docker's `latest` tag back. Runs of pull
  requests are ignored.
