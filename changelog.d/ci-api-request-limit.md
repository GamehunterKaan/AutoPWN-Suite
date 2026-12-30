### Functional changes

- A release or an install check on `main` that got no macOS runner is now restarted even when GitHub's hourly request
  limit is used up: `retry-missing-runners.yml` waits for the reset instead of failing. The 2.14.0 image and binaries
  came more than an hour later because of this.
- The ClusterFuzzLite job no longer uses up that limit. Its search for a stored corpus could request pages of the
  repository's artifact list without end.

### Security changes

- The ClusterFuzzLite fuzzers, which run in a third-party container, no longer receive the job token (it was read-only).
  No effect on the installed application.
