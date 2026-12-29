### Functional changes

- A resumed scan shows up on the dashboard at once, also when the page was already asking the server for the scan
  list. Before, it could take up to 10 seconds (#252).

### Security changes

- No security impact: the page asks the same signed-in routes for the same data, at most once more for each resumed
  scan (#252).
