### Functional changes

- `--daemon-install` stores the absolute path of the host file. The service runs in `/opt/autopwn-suite`, so it did not
  find a relative path and restarted every 5 seconds without scanning (#106).
- `--daemon-install` asks again when no target is set and the host file does not exist, cannot be read or contains no
  targets, for example only comments. The service exited and was started again every 5 seconds (#106).
- `--daemon-install` asks again for a scan interval of 0. The service scanned the network, exited, and was started again
  5 seconds later (#105). `--create-config` still accepts 0.

### Security changes

- The daemon can no longer be installed with an interval of 0, which scanned the network back to back (#105).
