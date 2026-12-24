### Functional changes

- A scheduled offline scan that searches for CVEs is skipped with a clear reason while the local vulnerability database
  is not ready. It started and failed each time. A scan that finds the database unavailable reports what to do instead of
  `Unexpected error (DatabaseUnavailable)` (#197).

### Security changes

- No security impact: the message is the application's own fixed text, not that of the underlying error (#197).
