### Functional changes

- "On vulnerabilities found" also sends the dashboard's email and webhook when a scan has a web finding of medium
  severity or higher, such as an SQL injection. Only CVEs counted before, so a web scan never triggered it. Findings of low
  or info severity, such as a missing response header, do not trigger it (#176).
- The webhook payload has a new `web_finding_count`; `vuln_count` still counts CVEs. The email lists the web findings of
  each host and no longer says "No open ports found" after a scan that did not look for ports (#176).

### Security changes

- A web scan's email now contains the URLs of its findings. Every query value in them is shown as `REDACTED`, as in the
  target; parameter names are shown (#176).
