### Functional changes

- A daily or weekly schedule has a time zone, such as Europe/Istanbul, and keeps its time on the clock when daylight saving
  time starts or ends. Existing schedules stay in UTC, and so does a new one unless another zone is chosen (#146).
- Adds `tzdata` as a Windows-only dependency (`sys_platform == "win32"`, bundled in the Windows standalone binary) so
  Python's `zoneinfo` resolves IANA time zones on Windows (#146).

### Security changes

- No security impact: a name that is not a time zone is refused (#146).
