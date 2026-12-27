### Functional changes

- On macOS, `-y` without a target now scans the local range, read from `ifconfig`. It was read with the `ip` command,
  which macOS does not have, so the run always exited with status 1 (#183).

### Security changes

- No security impact. Only the prefix of this machine's own address is read, and a mask of zero is refused (#183).
