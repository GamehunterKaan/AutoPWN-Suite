### Functional changes

- A `-c` or daemon configuration can name credential files: `apikey_file` in `[AUTOPWN]`, `email_password_file` and
  `webhook_file` in `[REPORT]`. The `--create-config` and `--daemon-install` wizards store such a path when a secret is
  answered with `file:PATH` (#139).

### Security changes

- The SMTP password, NVD API key and webhook URL no longer have to be stored in plain text in
  `/opt/autopwn-suite/autopwn-daemon.conf` (#139).
