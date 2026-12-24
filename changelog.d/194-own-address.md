### Functional changes

- A scan as root no longer says "Target ... seems to be us." for hosts outside the local network. The message now
  depends on the addresses of this machine, so it also appears for `127.0.0.1` without root (#194).

### Security changes

- No security impact: only the message about the local machine changes, not what is scanned (#194).
