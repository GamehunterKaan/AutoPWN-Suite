### Functional changes

- A scan can leave hosts out: `--exclude` and `--exclude-file` in the CLI, `exclude` and `excludefile` in the daemon's
  configuration, and an Exclude field in the dashboard's scan form, profiles and schedules. Addresses, networks, IPv4
  ranges and hostnames are accepted. A schedule adds its own hosts to those of its profile (#145).

### Security changes

- Excluded hosts get no traffic from discovery, port scans, noise mode or web checks. A list that is invalid or cannot be
  read stops the scan instead of being ignored (#145).
