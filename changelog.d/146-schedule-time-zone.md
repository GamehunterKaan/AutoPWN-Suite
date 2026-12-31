### Functional changes

- A daily or weekly schedule has a time zone, such as Europe/Istanbul, and keeps its time on the clock when daylight saving
  time starts or ends. Existing schedules stay in UTC, and so does a new one unless another zone is chosen (#146).

### Security changes

- No security impact: a name that is not a time zone is refused (#146).
