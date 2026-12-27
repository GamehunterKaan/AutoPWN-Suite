### Functional changes

- Host discovery waits at least half a second for an answer. On networks with a fast router, Nmap waited only 100 ms and
  missed most devices that answer slowly, such as phones and other Wi-Fi devices in power saving. A home network takes a
  few seconds longer (#254).

### Security changes

- No security impact.
