### Functional changes

- An empty or out-of-range web limit no longer blocks a network scan, or saving a profile, while web checks are off. The
  dashboard sends the default for that limit instead. With web checks on, the message that names the limit stays (#186).

### Security changes

- No security impact: the server checks the limits as before, and the replacement is its own default (#186).
