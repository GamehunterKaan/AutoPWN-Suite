### Functional changes

- A host timeout of 10000 seconds or more works. Nmap refuses such a number without a unit, so `--host-timeout`, the
  config file, the dashboard and `AutoScanner` now pass it as seconds, for example `10000s` (#181).

### Security changes

- No security impact: the same value is passed, now with its unit (#181).
