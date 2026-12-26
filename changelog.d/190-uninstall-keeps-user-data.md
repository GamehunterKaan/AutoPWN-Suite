### Functional changes

- `uninstall.sh` now removes only the files `install.sh` created (the virtual environment and, for a staged
  install, the source tree). Scan reports, downloaded exploits, `api.txt` and the daemon configuration stay in
  the application directory and their paths are printed (#190).

### Security changes

- No security impact: uninstallation is more conservative about which files it deletes, and no new data is
  written or read (#190).
