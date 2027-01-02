### Functional changes

- A website-only scan refuses a target whose hostname contains a sign that no hostname has, such as `bad;target` or
  `foo$bar`, or that starts with a dash, with the message at the target field. Before, the scan started, found no
  endpoint and stayed in the list as partial. Names with an underscore, international names and IPv6 addresses are
  accepted as before. A stored schedule with such a target is disabled when it comes due (#269).

### Security changes

- No security impact: a website-only scan does not run Nmap, and the curl proof of concept quotes its arguments (#269).
