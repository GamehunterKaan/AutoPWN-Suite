### Functional changes

- The check for "Target ... seems to be us." accepts only an IP address of this machine, as Nmap reports it.

### Security changes

- The check refuses an empty or unspecified address (`0.0.0.0`, `::`) instead of binding its socket to every interface.
  No scan passed one: code scanning (alert 52) took the empty ends of formatted strings for such an address.
