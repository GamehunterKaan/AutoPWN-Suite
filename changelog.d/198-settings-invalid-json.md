### Functional changes

- `PUT /api/settings` answers 400 `invalid_settings_type` to malformed JSON and to `null`. It answered 200 and saved
  nothing (#198).

### Security changes

- No security impact: a refused request stores nothing, as before (#198).
