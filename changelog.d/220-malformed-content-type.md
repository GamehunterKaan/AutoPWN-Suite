### Functional changes

- A page sent with a malformed `Content-Type` header, such as `text/html; charset`, no longer ends the web checks (#220).
- `requests` must be 2.33.1 or newer; the lockfile, the Docker image and the standalone binaries hold 2.34.2.

### Security changes

- AUTOPWN-SA-2026-026: a scanned site could end a CLI scan early with a malformed `Content-Type` header, because
  `requests` 2.33.0 raised an unexpected error for it: later targets were not scanned and no report was saved. The effect
  is on availability only (#220).
