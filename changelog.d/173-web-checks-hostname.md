### Functional changes

- After a port scan, web checks of a target given as a hostname now request that hostname, in the CLI and the
  dashboard, with and without host discovery. They requested its IP address, so a server with name-based virtual hosts
  answered with another site, and the certificate of an HTTPS site did not match (#173).
- When several requested hostnames have the same address, the web checks run for each of them (#173).

### Security changes

- Only a hostname that the user typed is used. A reverse DNS name, which whoever runs the address can set, still never
  decides where requests are sent (#173).
