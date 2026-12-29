### Functional changes

- `install.sh` run without `sudo` now stops, before it changes anything, when the daemon runs from the same application
  directory, and asks for `sudo bash install.sh`.
- For packagers: with `DESTDIR`, `install.sh` stages only the files that the build needs. `src` no longer holds the
  documentation, the tests, the scripts and the other requirements files.
- `uninstall.sh` also removes the daemon's configuration when AutoPWN Suite was installed with `PREFIX` or `APPDIR`.

### Security changes

- AUTOPWN-SA-2026-027 (medium): upgrading with `install.sh` without `sudo` gave the files that the root daemon
  runs to the user who started it. Anyone who did this should run `sudo bash install.sh` of this version.
- AUTOPWN-SA-2026-028 (low): `uninstall.sh` left the daemon's configuration, which can hold credentials, in
  `/opt/autopwn-suite` after an installation with `PREFIX` or `APPDIR`.
- AUTOPWN-SA-2026-029 (low): a package staged with `DESTDIR` could hold the API key, configurations and scan reports of
  the checkout that it was built in.
