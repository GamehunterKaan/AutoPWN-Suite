### Functional changes

- A web-only scan of a host no longer hides the open ports and CVEs that an earlier port scan found. The Hosts and
  Vulnerabilities tabs keep them, and the host shows "Latest scan: CVEs not checked" (#175).
- A host that was only web-scanned or only discovered shows "CVEs not checked" instead of "clean", and `GET /api/hosts`
  returns its `lookup_status` as `not_run` (#175).

### Security changes

- Known CVEs no longer disappear from the dashboard after a web-only scan, and a host whose CVEs were never looked up is
  no longer shown as clean (#175).
