### Functional changes

- The scan and profile forms no longer check or send the ports value when the scope is "Website only", which hides its
  field. Before, an invalid value typed earlier stopped the scan with a message about a field that was not on screen
  (#268).

### Security changes

- No security impact: the server still checks every ports value it receives (#268).
