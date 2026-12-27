### Functional changes

- The dashboard raises the timeout when speed 0, 1 or 2 is chosen for a scan or a profile, because Nmap waits so long
  between probes (5 minutes, 15 seconds and 0.4 seconds) that the default 240 seconds ends the scan early. The new value
  allows two probes for each selected port, or for Nmap's 1000 default ones, and follows the ports field. A timeout that
  you typed or that a profile holds is kept (#238).
- A hint below the speed names the new timeout, without opening Advanced Options, and warns when your own value is too
  short for the speed. The command line, the API and saved profiles keep their timeout (#238).
- The README's speed example includes 0, which `-s/--speed` already accepted (#238).

### Security changes

- No security impact: the dashboard only fills in a timeout that could already be typed there (#238).
