### Functional changes

- Scans that run at once in the dashboard now share one pace for their NVD requests: at least 8 seconds apart without an
  API key and 0.7 seconds with one. Each scan kept only its own pace, so together they could exceed NVD's limit, and a
  refused scan in `auto` mode used the local database for the rest of its run. A single scan without an API key keeps
  its pace; several at once each take longer (#137).

### Security changes

- No security impact: the same requests are sent, only later (#137).
