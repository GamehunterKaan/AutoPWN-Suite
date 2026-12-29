### Functional changes

- `uninstall.sh` now removes the files `install.sh` and the daemon installer created — the virtual
  environment, a `.venv.old` left by an interrupted upgrade, the staged source tree, and the daemon
  configuration — and prints the paths of anything else it leaves in the application directory (scan
  reports, downloaded exploits, `api.txt`) instead of deleting them silently (#190).

### Security changes

- Uninstalling now removes `autopwn-daemon.conf`, which can hold the SMTP password, NVD key or webhook URL,
  instead of leaving the secret-bearing configuration behind (#190).
