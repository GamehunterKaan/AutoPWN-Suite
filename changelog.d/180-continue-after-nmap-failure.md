### Functional changes

- When Nmap's port scan of one target fails, a CLI or daemon scan prints the error and continues with the remaining
  targets instead of ending. After the last target it sends the email or webhook report, which it did not send before
  when a port scan failed, saves its output, names the targets that failed and exits with status 1. Offline mode still
  sends nothing. A `json` report lists such a target with `scan_status` `error` and keeps the status of the others (#180).

### Security changes

- One host whose port scan fails no longer leaves the hosts after it unscanned (#180).
