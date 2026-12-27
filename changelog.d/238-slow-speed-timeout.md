### Functional changes

- The scan and profile forms show a hint next to the timeout when speed 0 or 1 is selected: Nmap waits so long between
  probes at these speeds that the default 240 seconds ends the scan early (#238).
- The README's speed example includes 0, which `-s/--speed` already accepted (#238).

### Security changes

- No security impact: only a text in the dashboard and an example in the README change (#238).
