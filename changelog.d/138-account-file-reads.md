### Functional changes

- The dashboard reads its account file again only after the file was replaced or changed, not at every request and
  every check of an open event stream (#138).

### Security changes

- `--web-reset-account` and an account change still end every session at the next request or stream check, and a missing
  or unreadable account file still blocks access: each check compares the file's identity, size and times (#138).
