### Functional changes

- `/api/hosts` copies only the one record per address that it returns, not every host of every stored scan. The answer
  is the same (#185).

### Security changes

- No security impact: the same data is returned to the same signed-in users (#185).
