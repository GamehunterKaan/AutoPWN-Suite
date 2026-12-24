### Functional changes

- When a scan stops or fails, a host that was still being scanned gets the final status of the scan. It stayed
  "Scanning". A resumed scan shows its stopped and failed hosts as "Scanning" again (#195).

### Security changes

- No security impact: only the status shown for a host changes (#195).
