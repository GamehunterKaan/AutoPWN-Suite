### Functional changes

- A scan whose worker thread cannot start, or cannot restart on a resume, ends with an error. It stayed "running" until
  the dashboard restarted, which also blocked offline mode (#196).

### Security changes

- No security impact: the job and the server log name only the class of the exception (#196).
