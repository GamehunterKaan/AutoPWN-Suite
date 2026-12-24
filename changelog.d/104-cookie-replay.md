### Functional changes

- Verifying a cookie finding, in the dashboard or with its downloaded PoC, chooses the check from the problem that the
  finding reports. The cookie's name could select another check: a missing `HttpOnly` flag on `__Secure-session` was replayed as a check of the
  `Secure` flag and shown as not reproduced (#104).

### Security changes

- Words such as `secure` or `hsts`, or a colon, in the name that a site gives its cookie no longer select another check
  when the finding is replayed, so a missing flag is not shown as not reproduced because of them (#104).
