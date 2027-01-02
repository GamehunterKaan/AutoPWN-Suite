### Functional changes

- The scan filter of the Web findings keeps its options while the scans are the same. Before, it got new ones every 5
  seconds, which closed its menu while it was open (#130).
- The dashboard no longer asks for the web findings while its page is hidden, and asks at once when it is shown again
  (#130).

### Security changes

- No security impact: the same requests are sent, only less often (#130).
