### Functional changes

- A `--nmap-flags` value that redirects the XML output or has an unmatched quote is now refused before host discovery,
  not after it (#169).

### Security changes

- A misconfigured daemon no longer runs host discovery against the network each time systemd restarts it (#169).
