### Functional changes

- "New Schedule" opens an empty, enabled form. It kept the name, target, profile, times and "enabled" state of the
  schedule that was edited last, so a new schedule could be saved for the wrong target or never run (#178).

### Security changes

- No security impact: only the starting values of a form change; the server checks a saved schedule as before (#178).
