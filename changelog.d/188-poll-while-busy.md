### Functional changes

- A scan started while the dashboard was already refreshing now shows up as soon as that refresh ends, not after up to
  10 seconds (#188).

### Security changes

- No security impact: the page sends the same read requests, one more in that case (#188).
