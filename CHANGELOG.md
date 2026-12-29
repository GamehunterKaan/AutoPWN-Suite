# Changelog

Release notes describe functional changes and security-relevant behavior.
Confirmed vulnerabilities and mitigation status are tracked separately in
[Security advisories](docs/SECURITY_ADVISORIES.md). The entries below backfill
existing release summaries; they do not retroactively claim artifact signing.

## [2.14.0] - 2026-12-29

### Functional changes

- When NVD fails during a scan with `--vuln-source auto` and lookups fall back to the local database,
  exploits you asked to download are still downloaded. Before, the download was skipped without a message for the
  rest of the scan. A scan you started as offline still downloads nothing (#108).
- The Docker images of new releases carry the labels `org.opencontainers.image.revision` (the source commit) and
  `org.opencontainers.image.version`. The signature backfill needs them, and no image since v2.7.0 had
  them. The images already published stay as they are and cannot be backfilled (#179).
- `uninstall.sh` now removes only the files `install.sh` and the daemon installer created — the virtual
  environment, a `.venv.old` left by an interrupted upgrade, the staged source tree, and the daemon
  configuration — and prints the paths of anything else it leaves in the application directory (scan
  reports, downloaded exploits, `api.txt`) instead of deleting them silently (#190).
- A resumed scan shows up on the dashboard at once, also when the page was already asking the server for the scan
  list. Before, it could take up to 10 seconds (#252).
- `install.sh` run without `sudo` now stops, before it changes anything, when the daemon runs from the same application
  directory, and asks for `sudo bash install.sh`.
- For packagers: with `DESTDIR`, `install.sh` stages only the files that the build needs. `src` no longer holds the
  documentation, the tests, the scripts and the other requirements files.
- `uninstall.sh` also removes the daemon's configuration when AutoPWN Suite was installed with `PREFIX` or `APPDIR`.
- The web dashboard and its sign-in page have a new design. Each tab is divided into numbered panes that scroll on their
  own, so the page fills the window and has no scrollbar of its own on a desktop. Every pane but the list of Settings
  sections can be enlarged, except on a phone, where each has the full width.
- The Active scans tab shows one scan at a time with all of its hosts, also the ones that wait their turn, next to its
  output, the selected host and a summary of severities and open ports. An older scan keeps showing the hosts as it saw
  them.
- Hosts, vulnerabilities, web findings and the terminal can be filtered by text, and hosts also by port or severity. The host
  table can be sorted. A host can be scanned again with the settings of the scan that found it, and the settings of the
  scan form can be saved as a profile.
- A service whose product and version give nothing to search for is now shown as "not checked" instead of as free of CVEs.
- The dashboard can be used from the keyboard: `1` to `9` go to a pane, `z` enlarges it, `/` filters, `n` goes to
  the target field and `?` lists the shortcuts and can turn them off. Tabs, scan rows and host rows can be reached with Tab,
  every scan-form field has a label, muted text has more contrast, and animations respect the reduced-motion setting.
- Dates on the dashboard follow its language. The Web security tab no longer counts reproduced findings and running web
  scans; a reproduced finding is still marked in the list, and running scans are under coverage.
- The output of a scan is in the language of the dashboard that shows it, and changing the language also changes the lines
  that are already there. It was a mix of English and the language the server was started in. `/api/log` follows the
  `X-App-Language` header and `/api/events` a `lang` parameter; an entry names the host it starts in `host`, and the start or the
  switching off of a schedule in `event`. The dashboard stays on the Language section when the language is changed.
- The notifications of a scan are in the language of the dashboard that started it or saved its schedule. A `language` set
  through the settings API still decides for them.
- A Turkish dashboard no longer shows English text for a refused target, a sign-in or account error, a scan that did not
  start, a failed database download or refused Nmap options, and its PDF reports are in Turkish. Every JSON error of the
  dashboard API now has a `code`, and a failed database update has an `error_code` (#189).
- The Scan filter of the Vulnerabilities tab offers every scan that found CVEs and shows all that it found. It offered only
  the latest scan of each host, so a second scan with fewer ports hid the CVEs of the first.
- A new schedule that runs at an interval first runs when one interval has passed; it started its first scan within a minute.
  The interval also starts anew when the schedule is switched on again or its interval is changed. Settings shows when the first run is due.
- The output of a scan says when it was stopped, and how a scan with web checks alone ended. Its times are in the time zone of the
  browser instead of UTC. `Enter` saves a profile or a schedule.
- The web findings of a host are listed by severity, and a list of web findings shows the evidence of each and, with more than
  one scan, its age.
- The dashboard brings its own font, JetBrains Mono (SIL Open Font License 1.1), and shows the project logo.
  The sign-in page uses the font only where it is installed.
- `GET /api/scans/<scan_id>/hosts` returns the hosts of one scan. In `GET /api/scans`, `waiting` lists the targets that
  a running scan has not reached yet. Each port of a host has `searched`: whether its CVEs could be looked up.

### Security changes

- No security impact: offline mode still blocks the download, and the same download code runs for the same
  confirmed request (#108).
- Signatures can be added later to a new release whose own signing failed. The check that ties an image to its reviewed
  commit is unchanged (#179).
- `autopwn-daemon.conf`, which can hold the SMTP password, NVD key or webhook URL, is still removed now that
  other files stay in the application directory (#190).
- No security impact: the page asks the same signed-in routes for the same data, at most once more for each resumed
  scan (#252).
- AUTOPWN-SA-2026-027 (medium): upgrading with `install.sh` without `sudo` gave the files that the root daemon
  runs to the user who started it. Anyone who did this should run `sudo bash install.sh` of this version and follow the
  mitigation in the advisory.
- AUTOPWN-SA-2026-028 (low): `uninstall.sh` left the daemon's configuration, which can hold credentials, in
  `/opt/autopwn-suite` after an installation with `PREFIX` or `APPDIR`.
- AUTOPWN-SA-2026-029 (low): a package staged with `DESTDIR` could hold the API key, configurations and scan reports of
  the checkout that it was built in.
- No security impact: the new route is read-only and requires sign-in like the others, the waiting targets are redacted
  like the target of a scan, and scanned text is still escaped before it reaches the page. The font is served by the dashboard itself, after sign-in,
  and the language header and parameter are checked against the supported languages. The values in a line of the scan output are
  redacted and cleaned of control characters before the line is stored, in every language.
  The new error codes name the reason that the error text already gave, so a refused sign-in reveals nothing more.

## [2.13.1] - 2026-12-27

### Functional changes

- A `--nmap-flags` value that redirects the XML output or has an unmatched quote is now refused before host discovery,
  not after it (#169).
- After a port scan, web checks of a target given as a hostname now request that hostname, in the CLI and the
  dashboard, with and without host discovery. They requested its IP address, so a server with name-based virtual hosts
  answered with another site, and the certificate of an HTTPS site did not match (#173).
- When several requested hostnames have the same address, the web checks run for each of them (#173).
- On macOS, `-y` without a target now scans the local range, read from `ifconfig`. It was read with the `ip` command,
  which macOS does not have, so the run always exited with status 1 (#183).
- A scan started while the dashboard was already refreshing now shows up as soon as that refresh ends, not after up to
  10 seconds (#188).
- CI: the fuzzing builds use the current `v1` base image of OSS-Fuzz (#246).
- CI: the pinned GitHub Actions are updated: CodeQL 4.39.7, the PyPI publish action 1.14.3, Scorecard 2.6.0 and the Cosign
  installer 4.1.4. Releases are still signed with Cosign 3.0.6. Scorecard versions before 2.5.0 stop working, because the
  registry of their image was retired (#247).
- Host discovery waits at least half a second for an answer. On networks with a fast router, Nmap waited only 100 ms and
  missed most devices that answer slowly, such as phones and other Wi-Fi devices in power saving. A home network takes a
  few seconds longer (#254).
- The Docker image is built on Alpine Linux instead of Debian and comes with Nmap 7.992 instead of 7.95. An image that
  is built on it and installs packages has to use `apk` instead of `apt-get`. The image no longer contains pip.
  It also corrects a bug of Nmap 7.992 that kept most version detection scripts from running (nmap/nmap#3557).
- `scripts/update_base_image.py` pins the base image and the exact version of every Alpine package in it, and
  `scripts/collect_changelog.py` now runs it for each release. A pull request that changes the image or the version
  builds the image twice, compares the bytes and scans it.

### Security changes

- A misconfigured daemon no longer runs host discovery against the network each time systemd restarts it (#169).
- Only a hostname that the user typed is used. A reverse DNS name, which whoever runs the address can set, still never
  decides where requests are sent (#173).
- No security impact. Only the prefix of this machine's own address is read, and a mask of zero is refused (#183).
- No security impact: the page sends the same read requests, one more in that case (#188).
- No security impact: the image only builds the fuzz targets in CI and is not part of a release (#246).
- The CodeQL action fixes GHSA-r4rr-x8p7-qv2x, which could expose tokens that are passed to its `init` step; no workflow
  here passes one. The PyPI publish action fixes GHSA-5xjx-3w67-w9x9 and checks the hashes of its own dependencies (#247).
- No security impact: discovery sends the same requests and waits longer for the answers (#254).
- The image of 2.13.0 contained packages with known vulnerabilities, three of them rated critical. The review found none
  that AutoPWN Suite exposes. The new image has the fixed versions, among them Nmap 7.992, whose fixes stop a hostile
  target from hanging or crashing some scans.
- A release now stops when a package in its image, not only a Python package, has a known vulnerability. Alpine deletes
  replaced package versions, so an older release's image cannot be rebuilt from its source once one of them is gone.

## [2.13.0] - 2026-12-27

### Functional changes

- Verifying a cookie finding, in the dashboard or with its downloaded PoC, chooses the check from the problem that the
  finding reports. The cookie's name could select another check: a missing `HttpOnly` flag on `__Secure-session` was replayed as a check of the
  `Secure` flag and shown as not reproduced (#104).
- `--daemon-install` stores the absolute path of the host file. The service runs in `/opt/autopwn-suite`, so it did not
  find a relative path and restarted every 5 seconds without scanning (#106).
- `--daemon-install` asks again when no target is set and the host file does not exist, cannot be read or contains no
  targets, for example only comments. The service exited and was started again every 5 seconds (#106).
- `--daemon-install` asks again for a scan interval of 0. The service scanned the network, exited, and was started again
  5 seconds later (#105). `--create-config` still accepts 0.
- The dashboard's speed lists name each value as Nmap does: 0 paranoid, 1 sneaky, 2 polite, 3 normal, 4 aggressive,
  5 insane. They called 1 "Paranoid" and 2 "Sneaky", while the scan ran `-T1` (sneaky) and `-T2` (polite) (#110).
- Speed 0 can be chosen for a scan and for a profile. A profile created through the API with speed 0 showed an empty
  speed in the dashboard, and saving it or starting a scan from it returned 400 (#110).
- Packaging: `pyproject.toml` declares the project's metadata in the standard `[project]` table, so Poetry 2.5.1 no longer
  warns about deprecated fields. The locked versions, the `autopwn-suite` command and the `update` extra stay the same;
  the package names its license as `License-Expression: Apache-2.0` instead of a classifier (#117).
- A web-only scan of a host no longer hides the open ports and CVEs that an earlier port scan found. The Hosts and
  Vulnerabilities tabs keep them, and the host shows "Latest scan: CVEs not checked" (#175).
- A host that was only web-scanned or only discovered shows "CVEs not checked" instead of "clean", and `GET /api/hosts`
  returns its `lookup_status` as `not_run` (#175).
- "On vulnerabilities found" also sends the dashboard's email and webhook when a scan has a web finding of medium
  severity or higher, such as an SQL injection. Only CVEs counted before, so a web scan never triggered it. Findings of low
  or info severity, such as a missing response header, do not trigger it (#176).
- The webhook payload has a new `web_finding_count`; `vuln_count` still counts CVEs. The email lists the web findings of
  each host and no longer says "No open ports found" after a scan that did not look for ports (#176).
- Email notifications can be turned off in the dashboard. Unticking "Enable email notifications" hid the Save button,
  so the server kept sending; the buttons now stay visible, as they do for webhooks (#177).
- "New Schedule" opens an empty, enabled form. It kept the name, target, profile, times and "enabled" state of the
  schedule that was edited last, so a new schedule could be saved for the wrong target or never run (#178).
- When Nmap's port scan of one target fails, a CLI or daemon scan prints the error and continues with the remaining
  targets instead of ending. After the last target it sends the email or webhook report, which it did not send before
  when a port scan failed, saves its output, names the targets that failed and exits with status 1. Offline mode still
  sends nothing. A `json` report lists such a target with `scan_status` `error` and keeps the status of the others (#180).
- A host timeout of 10000 seconds or more works. Nmap refuses such a number without a unit, so `--host-timeout`, the
  config file, the dashboard and `AutoScanner` now pass it as seconds, for example `10000s` (#181).
- Creating, editing or deleting a profile or schedule in the dashboard takes effect only after it was saved. When the
  save failed, the request returned an error but the change stayed active until a restart: trying again created a
  duplicate, and a schedule that was reported as failed still ran. A schedule that could not be turned off or deleted
  because the save failed therefore stays active (#184).
- On Windows, saving settings, profiles or schedules tries again for half a second when another program, such as a virus
  scanner, holds the file (#184).
- An empty or out-of-range web limit no longer blocks a network scan, or saving a profile, while web checks are off. The
  dashboard sends the default for that limit instead. With web checks on, the message that names the limit stays (#186).
- The scan cards of the dashboard keep "Finished ... ago" and "Started ... ago" up to date while the page stays open.
  Before, the text froze as soon as the scan data stopped changing (#187).
- Release: both release workflows stop in their first job when a version such as `2.13.0-rc.1` is not marked as a
  pre-release on GitHub, or a stable one is. GitHub named such a release candidate the latest release, and
  `--check-update` offered it to everyone (#191).
- Release: re-running the failed jobs of an older release no longer moves Docker's `latest` tag back to it. Which release
  is the latest is asked right before the tags are set. The AUR package is never replaced by an older version (#192).
- A scan as root no longer says "Target ... seems to be us." for hosts outside the local network. The message now
  depends on the addresses of this machine, so it also appears for `127.0.0.1` without root (#194).
- Documentation: the numbers of locked dependencies, of license corrections and of the commands that a staged
  `install.sh` prints are correct again, and a test checks the first two (#202).
- CI: Dependabot proposes weekly updates of the pinned GitHub Actions and of the fuzzing base image (#206).
- The dashboard raises the timeout when speed 0, 1 or 2 is chosen for a scan or a profile, because Nmap waits so long
  between probes (5 minutes, 15 seconds and 0.4 seconds) that the default 240 seconds ends the scan early. The new value
  allows two probes for each selected port, or for Nmap's 1000 default ones, and follows the ports field. A timeout that
  you typed or that a profile holds is kept (#238).
- A hint below the speed names the new timeout, without opening Advanced Options, and says that fewer ports shorten it.
  It warns when your own value is too short for the speed. The command line, the API and saved profiles keep their
  timeout (#238).
- The README's speed example includes 0, which `-s/--speed` already accepted (#238).
- The check for "Target ... seems to be us." accepts only an IP address of this machine, as Nmap reports it.
- Documentation: the README is a short overview. Its reference text moved to new pages in `docs/`:
  `INSTALLATION.md`, `DASHBOARD.md`, `WEB_CHECKS.md`, `VULNERABILITY_DATA.md` and `UPDATING.md`.
- The README ends with a Thanks section that shows every contributor with their picture and name, most commits first.
  `scripts/collect_changelog.py` regenerates it from GitHub's contributor list for each release.
- CI: install smoke jobs on `main` and `dev` that got no macOS runner are rerun as soon as their run ends, up to 40
  attempts within a day. GitHub started the hourly schedule only every 4 to 8 hours, so it is now only a backup.
- Release: a release whose macOS binary got no runner is resumed the same way. The Docker image and the downloads of
  2.12.0 waited until its run was rerun by hand.

### Security changes

- Words such as `secure` or `hsts`, or a colon, in the name that a site gives its cookie no longer select another check
  when the finding is replayed, so a missing flag is not shown as not reproduced because of them (#104).
- The daemon can no longer be installed with an interval of 0, which scanned the network back to back (#105).
- No security impact: the scan ran the selected number before and after; only its label and the missing 0 change (#110).
- No security impact: the same dependencies with the same constraints are installed (#117).
- Known CVEs no longer disappear from the dashboard after a web-only scan, and a host whose CVEs were never looked up is
  no longer shown as clean (#175).
- A web scan's email now contains the URLs of its findings. Every query value in them is shown as `REDACTED`, as in the
  target; parameter names are shown (#176).
- An operator can now stop the dashboard from emailing scan results. Nothing else changes (#177).
- No security impact: only the starting values of a form change; the server checks a saved schedule as before (#178).
- One host whose port scan fails no longer leaves the hosts after it unscanned (#180).
- No security impact: the same value is passed, now with its unit (#181).
- A schedule whose creation, edit or deletion was reported as failed no longer differs from the saved one, so the
  dashboard does not start scans that its owner was told were not scheduled (#184).
- No security impact: the server checks the limits as before, and the replacement is its own default (#186).
- No security impact: the page redraws data that it already has (#187).
- An installation that follows Docker's `latest` tag or the AUR is not taken back to a release without the newer fixes
  (#192). The job that pushes the image can now read the repository, and still not write to it.
- No security impact: only the message about the local machine changes, not what is scanned (#194).
- No security impact: only the documentation of the checks changes (#202).
- Pinned actions no longer stay at an old version until somebody looks. An action's update waits until its release is a
  week old. A weekly read-only workflow, `pinned-inputs.yml`, fails once the Debian snapshot and base image of the
  container or the interpreter of the standalone binaries were pinned more than 90 days ago, because Dependabot does not
  cover them (#206).
- No security impact: the dashboard only fills in a timeout that could already be typed there (#238).
- The check refuses an empty or unspecified address (`0.0.0.0`, `::`) instead of binding its socket to every interface.
  No scan passed one: code scanning (alert 52) took the empty ends of formatted strings for such an address.
- No security impact: only documentation changes. The names in the Thanks section are escaped, a name with markup in it is
  replaced by the login, and the pictures come from GitHub.
- `retry-missing-runners.yml` can now rerun jobs of the newest release that never started. It keeps `actions: write` in its
  one job, checks out no code and holds no secret; the release jobs run the tagged workflow, as in a rerun by hand. A
  release with a real failure is not rerun, nor an older one. Runs of pull requests are ignored.

## [2.12.0] - 2026-12-24

### Functional changes

- Includes the changes of [2.11.1-rc.1](https://github.com/GamehunterKaan/AutoPWN-Suite/releases/tag/v2.11.1-rc.1); there is no stable 2.11.1.
- A dashboard tab that still holds an old CSRF token after another tab signs in again can recover without a manual
  reload: CSRF rejections now include `code: csrf_invalid`, `auth.js` refreshes `/api/auth/session` and retries
  non-account mutations once. Account updates are not replayed automatically, preventing a stale username form from
  undoing a change made in another tab; a failed sign-out also displays the localized server error (#207).
- `--output-type json` (INI `output_type = json`, also offered by the daemon's configuration wizard) saves a CLI or
  daemon scan as JSON in the structure of the dashboard's scan export: target, status, hosts with their ports and
  CVEs, web findings and coverage. The other output types are unchanged (#142).
- Windows: with `-y` and no target, the local range is read from the adapter that has exactly this machine's address.
  An address that only contains it could be taken instead and gave the wrong range, and a gateway line with it ended
  in a `KeyError`, as did a subnet mask wider than /16. An address that `ipconfig` does not list made it read past the
  end of the output forever (#114).
- `-y` without a target exits with status 1 when the local range cannot be detected, on every system. It asked for a
  target, which blocked an unattended run (#114).
- `--output-type sarif` (INI `output_type = sarif`, also offered by the daemon's configuration wizard) saves the CVEs
  and web findings of a CLI or daemon scan as a SARIF 2.1.0 log for code-scanning tools. A scan that stopped still
  saves a valid log, marked `executionSuccessful: false` (#142).
- Poetry CI cache fix (#203): virtualenv is created in-project and cached by Python version.
- `--daemon-install` on a Linux host without `systemctl` says that the daemon needs systemd and exits with status 1
  before it asks any question. It asked everything and then ended in a traceback. A unit file that cannot be written
  for a reason other than permissions, or a `systemctl` that cannot be started, is reported the same way (#199).
- `--apply-update` reports an error that names both versions when pipx, uv or pip exits with status 0 but leaves an
  older version installed, for example because PyPI does not have the release yet. It said "Already up to date" (#193).
- openSUSE: the nmap install now runs `zypper` with its global option before the subcommand, in both the automatic path and the manual menu (#200).
- The web crawler reads a `text/html` page whose `Content-Type` has no charset in the encoding the page declares, or as
  UTF-8 when the bytes are valid UTF-8. It read every such page as ISO-8859-1, so a UTF-8 page with `<a href="/ürün?id=1">` made
  the scan request `/%C3%83%C2%BCr%C3%83%C2%BCn?id=1`, and the real page was missed (#182).
- When a scan stops or fails, a host that was still being scanned gets the final status of the scan. It stayed
  "Scanning". A resumed scan shows its stopped and failed hosts as "Scanning" again (#195).
- A scan whose worker thread cannot start, or cannot restart on a resume, ends with an error. It stayed "running" until
  the dashboard restarted, which also blocked offline mode (#196).
- A scheduled offline scan that searches for CVEs is skipped with a clear reason while the local vulnerability database
  is not ready. It started and failed each time. A scan that finds the database unavailable reports what to do instead of
  `Unexpected error (DatabaseUnavailable)` (#197).
- `PUT /api/settings` answers 400 `invalid_settings_type` to malformed JSON and to `null`. It answered 200 and saved
  nothing (#198).
- The dashboard's "PoC & Verify" tab loads its code when it is opened before the finding has arrived. It stayed blank
  until it was clicked again (#201).
- A page sent with a malformed `Content-Type` header, such as `text/html; charset`, or with a charset that is not a
  common web encoding no longer ends the web checks. Such a page is read as UTF-8 (#220).
- `requests` must be 2.33.1 or newer; the lockfile, the Docker image and the standalone binaries hold 2.34.2.
- Change notes are written as one file per pull request in `changelog.d/`, and `scripts/collect_changelog.py` moves them
  into `CHANGELOG.md` at a release. Pull requests that edited the same lines of `CHANGELOG.md` conflicted after each merge.
- The macOS install smoke tests and the macOS binary build run on a push to `main` and at a release, not on pull requests,
  where most runs failed because GitHub had no free macOS arm64 runner. A new push to a pull request cancels its older run.
- A page that the HTML parser refuses no longer ends the web checks. The crawler, the content checks, the host-header
  probes and the reflected XSS check note that the page was not fully analysed and go on, so the scan is reported as
  partial. Which pages are refused depends on the versions of Python and Beautiful Soup. With the locked Beautiful Soup
  4.13.4 they include `<![DATA[ x ]]>` on Python 3.11.9, a page that ends with `&#0f` on 3.14.4, and a character
  reference of 5,000 digits on both.
- CI: install smoke jobs on `main` and `dev` that GitHub ended without starting them, for lack of a macOS runner, are
  rerun every hour for a day after the push. A run with a real failure is not rerun.
- The Windows binary of a stable release is published without an Authenticode signature until SignPath has imported the
  project's certificate, as in 2.11.0 and earlier, so Windows SmartScreen can warn about it. The release notes say so. A
  prerelease's Windows binary still gets SignPath's test signature.

### Security changes

- No security impact: CSRF validation, session revocation and same-origin checks are unchanged; the browser refreshes
  its current session token and retries safe-to-replay requests after the server explicitly returns `csrf_invalid`,
  while account form submissions remain user-confirmed (#207).
- The zypper command fix has no security impact.
- No security impact: the `--apply-update` change only corrects what is reported after the package manager ran (#193).
- The JSON report redacts the target like the dashboard's export (`redact_target`), holds no API key, email password
  or webhook URL, and records the class of an exception instead of its text (#142).
- The SARIF report is made from the JSON report, so it redacts the same target, holds no credential and names only the
  class of an exception. Text from a scanned host or a CVE record cannot add a link to its messages. It lists hosts
  and possible vulnerabilities: check who can read the code-scanning alerts before uploading it (#142).
- **Behavior change:** command-line flags now take precedence over the config file, which takes precedence over
  the built-in defaults. A config value applies only when its flag was not typed, so `-c scan.conf --mode evade`
  runs in evade mode with `mode = normal` in the file, and a flag typed with its default value (`--mode normal`)
  wins too. A typed `-hf` also replaces a `target` in the file, and a typed `-of` an `output`. The file used to
  replace every typed flag. A command that relies on the file overriding a flag must
  drop that flag. The installed daemon passes only `-c`, so its scans are unchanged (#134).
- A config file no longer cancels a restriction typed on the command line, such as `--offline` with
  `offline = false` or `--web-host 127.0.0.1` with `host = 0.0.0.0` in the file. A typed `--insecure-tls` likewise
  wins over `insecure_tls = false` in the file (#134).
- On Windows, `-y` without a target no longer scans a range taken from another adapter's subnet mask. The range of an
  adapter with a mask wider than /16 is now scanned as it already was on Linux; a mask of `0.0.0.0` is refused (#114).
- No security impact: Poetry CI cache key includes the Python version; cache scope is unchanged (#203).
- No security impact. On a host without `systemctl`, `--daemon-install` now stops before it writes a configuration,
  which can hold secrets, or creates `/opt/autopwn-suite`; the installed files and their modes are unchanged (#199).
- The crawler's requests stay same-origin and within its limits. The charset that a page declares is untrusted, so it
  is looked for in the first 1,024 bytes only and used only if it names a common web encoding (#182).
- No security impact: only the status shown for a host changes (#195).
- No security impact: the job and the server log name only the class of the exception (#196).
- No security impact: the message is the application's own fixed text, not that of the underlying error (#197).
- No security impact: a refused request stores nothing, as before (#198).
- No security impact: the same request is sent, only later (#201).
- AUTOPWN-SA-2026-026: a scanned site could end a CLI scan early with its `Content-Type` header, because `requests` 2.33.0
  or the decoder that the header named raised an unexpected error: later targets were not scanned and no report was saved.
  One decoder could instead slow the scan down. The effect is on availability only. Updating `requests` alone is not
  enough (#220).
- No security impact: the release notes still need functional and security notes for the version, and the macOS binary
  is still built twice and compared before it is published.
- AUTOPWN-SA-2026-025: a scanned site could end a CLI scan early with a page that the HTML parser refuses: the scan stopped with a
  traceback, later targets were not scanned and no report was saved. In the dashboard the remaining web checks of that
  endpoint were lost, and it was marked partial. The effect is on availability only.
- `retry-missing-runners.yml` holds `actions: write` in its one job. It runs from `main` only, checks out no code, holds
  no secret and reads only the state of runs and jobs from the GitHub API.
- Verify the Windows binary with the Sigstore-signed `SHA256SUMS`, as before. Only a reviewed switch
  (`STABLE_RELEASES_SIGNED`) lets a stable release through unsigned: a signing request that fails still stops the release.

### Contributors

Thank you to everyone who contributed to this release:

- @GamehunterKaan: Pass secrets to the AUR workflow in release runs (#162), docs(readme): a failed Nmap port scan saves the recorded output (#167), Release 2.11.1-rc.1: sign the Windows binary through SignPath (#170), Merge nine reviewed pull requests, stop changelog conflicts, and take macOS jobs off pull requests (#223), Rerun install smoke jobs that never got a runner (#224)
- @orshih6: Toast failed settings, profile and schedule requests in the dashboard (#163)
- @TheVoidJulius: docs: use request_delay_ms in the web scan controls list (#164)
- @Goldloli: fix(web): refuse a non-object body on POST /api/scan/stop instead of a 500 (#165), fix(web): let the OS Detection checkbox decide whether a scan runs -O (#168)
- @VamikaSinghal: fix(daemon): wait for the scan interval after a failed scan (#166)
- @GuerinecheMI: fix(config): let explicit CLI flags take precedence over config file (#171), feat(output): add json output type for CLI and daemon scans (#172), fix(daemon): report a missing systemd instead of a traceback (#212), feat(output): add sarif output type for CLI and daemon scans (#213)
- @lidabin52-lgtm: fix(web): recover stale CSRF sessions after re-login (#209), fix(web): reject malformed settings JSON (#214)
- @ZweeTy23: fix(utils): automatic Nmap install uses a valid zypper command (#211)
- @omerdeb: fix(web): load PoC when tab is opened before finding details arrive (#215), fix(web): mark scan as error if worker thread fails to start (#216), fix(web): finalize scanning hosts on mark_done and mark_error (#217), fix(web): skip scheduled offline scans when local DB is unavailable (#218)
- @and910805: fix(web): crawl pages in the encoding they declare (#219), fix: read the Windows local range from the exact address (#222)
- @Supposeduck30: fix(update): report an error when the package manager installed nothing (#221)

### New contributors

- @TheVoidJulius made their first contribution in #164
- @GuerinecheMI made their first contribution in #171
- @lidabin52-lgtm made their first contribution in #209
- @ZweeTy23 made their first contribution in #211
- @omerdeb made their first contribution in #215
- @and910805 made their first contribution in #219
- @Supposeduck30 made their first contribution in #221

**Full Changelog**: https://github.com/GamehunterKaan/AutoPWN-Suite/compare/v2.11.0...v2.12.0

## [2.11.1-rc.1] - 2026-12-18

### Functional changes

- The Windows binary of a stable release is Authenticode-signed with the SignPath Foundation certificate through
  SignPath ([code signing policy](https://github.com/GamehunterKaan/AutoPWN-Suite#code-signing-policy)); a prerelease's Windows binary gets SignPath's
  test signature, which Windows does not trust. The release notes carry SignPath's attribution. To compare a
  rebuild with the signed file, `scripts/authenticode.py` checks that it is the build plus a signature and
  nothing else ([how](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/BUILDING.md#rebuilding-a-standalone-binary)). The macOS binary is still not notarized.
- The Windows binary shows the AutoPWN Suite logo as its icon instead of PyInstaller's default icon.
- The dashboard's OS Detection checkbox now decides whether a port scan run as root uses Nmap's `-O`; without root
  the scanner still drops `-O` with a warning. The scanner added it whenever it ran as root, so an unticked box
  still sent OS fingerprinting probes, and ticking it only gave Nmap a second `-O`. The scan form's preview and the scan cards showed `-O` for the same reason and now follow the
  setting; the command line keeps at most one. The CLI is unchanged: it still runs `-O` as root.
- A stable release run now updates the AUR package. The release workflow called `publish-aur.yml` without passing
  it any secrets, so its push job saw no `AUR_SSH_PRIVATE_KEY` and failed for v2.11.0, which was pushed by a
  manual run instead.
- `docs/INTERFACES.md` names the web scan delay control `request_delay_ms`, as the code and dashboard do.
  It listed `min_delay_ms`, which the API rejects as an unknown control.
- The dashboard's NVD key and email save, test email, test webhook, and profile and schedule save and
  delete actions show an error toast when the server cannot be reached or answers with a page that is not
  JSON, such as a proxy's 502 page. They showed nothing and left an unhandled rejection in the console.
  Deleting a profile or schedule also reports a refused request (for example 403 or 500), which was silent.
- `POST /api/scan/stop` answers 400 `invalid_json_body` when the request body is valid JSON that is not an
  object (`[1]`, `"x"`, `7`) instead of raising `AttributeError` for a 500. The route parses its body with
  `force=True`, so a body sent with a content type other than `application/json` skipped the dashboard-wide
  object check; every other route already refused it, or read a falsy one (`[]`, `0`, `""`, `false`) as an
  empty object.
- A daemon whose scan fails (an NVD lookup or Nmap failure) waits for its next scan interval before it exits
  with status 1, as it already did when discovery found no hosts. It exited at once, so systemd restarted
  it after five seconds and a lasting failure, such as no route to the NVD, turned an hourly scan into
  continuous scanning. The reason is printed when the round fails and the output recorded so far is still
  saved; a run without a scan interval exits at once with the message, as before.
- `README.md` says that a failed Nmap port scan saves the output recorded so far, as the CLI has done since
  the port scan failure got its own exception. It said such a scan saves nothing, which holds only for a
  target or Nmap option that validation refuses.
- Documentation corrections: `docs/INTERFACES.md` says that `os_detection` adds `-O` only as root (without root
  the scanner drops it with a warning) and that `POST /api/scan/stop` accepts a `null` body. `README.md` says
  that a refused Nmap option ends a scan after host discovery and that a daemon exits at once on a refused
  target or option. `docs/CONTINUITY.md` says that the sign jobs use the Docker Hub secrets too.

### Security changes

- A new `authenticode` job in `publish-docker.yml` submits the double-built Windows binary to SignPath with the
  new `SIGNPATH_API_TOKEN` secret of the `signpath` environment, the only secret it holds (with `contents: read`
  and `actions: read`). For a stable release SignPath verifies that the binary is an artifact of a GitHub-hosted
  run of this repository and signs it only after an approver approves. The job requires a valid SignPath
  Foundation signature, refuses a signed file that differs from the build outside the signature, and smoke-tests
  it; the Docker push and the Sigstore signing wait for it, and `SHA256SUMS` and the signed manifest bind the
  signed file, whose hash the signing job checks.
- No security impact. The Windows binary carries the project logo as its icon; the build stays reproducible and
  bundles nothing else.
- `publish-pypi.yml` passes its secrets to `publish-aur.yml` with `secrets: inherit`. The called workflow can
  now reference the Docker Hub secrets too; a test checks that it references only `AUR_SSH_PRIVATE_KEY`, which
  only its `push` job uses, in the `aur` environment.
- A failed daemon round no longer repeats the Nmap scan of the configured targets every five seconds; the
  daemon sends at most one scan per interval whether a round succeeds, finds no hosts or fails in a lookup,
  host discovery or the port scan (a refused target or Nmap option still exits at once). No other
  security impact: what a scan sends, the saved output and the reports are unchanged.
- No security impact. The dashboard only reports failed requests it already sent; requests, sign-in and
  CSRF handling are unchanged.
- No security impact. A scan from the dashboard no longer sends OS fingerprinting probes when its OS Detection
  checkbox is unticked; sign-in, the routes and the arguments built from the structured fields are unchanged.
- No security impact. The README describes which failed scans save their output; no code changes.
- No security impact. The interface documentation is corrected; no code changes.
- No security impact. The README, interface and continuity documentation are corrected; no code changes.

## [2.11.0] - 2026-12-01

### Functional changes

- Offline keyword searches scan a new `descriptions` table of the local vulnerability database, which
  holds only each CVE's ID and searched description, and read the stored record only for the matches,
  instead of reading every record of the `cves` table. On the full NVD mirror (about 417,000 CVEs) a
  search for a specific product took 0.3 to 0.35 s instead of 1.0 to 1.9 s on one Windows machine; searches
  that match thousands of CVEs gain less, since decoding the matches dominates. Results are unchanged. The
  table makes the database about 210 MB larger. The next `--update-vuln-db` builds it from the descriptions
  the database already holds, without downloading the feeds again; until then a database without it is
  searched as before. A database last updated by an earlier release, which would leave the table stale, is
  also searched as before and gets the table rebuilt at its next update.
- The Arch Linux AUR package `python-autopwn-suite`, last updated for 2.1.5, is maintained from
  `packaging/aur/PKGBUILD` and updated by CI (`publish-aur.yml`) after each stable PyPI release. The
  PKGBUILD now builds the poetry-core sdist with `python-build` and `python-installer`, checks its sha256,
  and lists the current dependencies, the Apache-2.0 license and the GitHub upstream URL.
- Scans that use the local vulnerability database search it for up to four services at once, in the CLI,
  the dashboard and the Python API. Each search scans every CVE description in SQLite, so a host with several services is looked up about twice as fast. Results, their order and
  the output are unchanged. Online NVD lookups still run one at a time because of NVD's rate limit. Ctrl+C
  during a local lookup on the command line still skips that service, and the services after it are
  still looked up.
- The default `auto` vulnerability source searches a local database updated within the last 7 days
  instead of NVD, so it is faster and needs no API key; with an older or no local database it tries NVD
  first and falls back to the local one as before. The scan is not offline either way: exploit downloads,
  web checks and notifications still run. The local database now stays up to date on its own: before an
  `auto` scan the CLI updates one that is a day old, and the dashboard does the same in the background
  while the new Settings switch "Keep the local database up to date automatically"
  (`vulnerability_db_auto_update`, on by default) is on. Only the yearly feeds that changed download.
  Without a local database, `auto` scans recommend downloading it (in the CLI output and in the dashboard's
  scan log), as do the dashboard's Settings; nothing downloads a first database on its own. `--vuln-db-status` and `GET /api/vulnerability-database` report
  `fresh` and `refresh_due`, and the dashboard's Settings badge also marks a database older than 7 days.
- The Turkish command-line catalog was regenerated: it now translates the local database messages above
  and the release-manifest, update-method and update-command messages that were missing from it. The new
  entries are machine-translated and marked fuzzy for review, like the rest of the catalog.

- After a temporary failure loading the dashboard session, the next dashboard request retries
  automatically. Recovery preserves account edits and validation messages without a page reload.
- The reflected XSS check and the dashboard's PoC re-verification report a script element or HTML event
  handler only when its code is the payload's own (`alert('…')` for the four built-in payloads), or an inline
  script whose text holds the payload's raw markup up to its trailing `</script>`, where the payload breaks
  out of an existing script. A page that echoed the payload raw where it runs nothing, such as a quoted
  attribute value, and also carried an escaped copy in a script, such as a JSON state object, was reported
  as "Unescaped reflection in script element" and confirmed on re-verification (#125).
- Web request pacing counts the delay from the end of the previous request (its response read, or its
  failure), not from its start. The pause shrank by the time the target took to answer, and a target
  slower than the delay got none: with a 2-second delay and 3-second answers, each request went out as
  soon as the previous answer arrived. TLS handshakes are paced the same way. The README described the
  old behaviour ("between request starts") (#127).
- The dashboard's notification e-mail shows the targets and options Nmap recorded for each port scan the
  job ran, as `nmap` followed by them, one "Command:" line per scan, instead of a command rebuilt from the
  scan mode, speed and host timeout. It leaves out the Nmap executable path and the options the scanner adds
  for its own output and progress (`-oX -`, `-v`, `--stats-every 1s`).
  The rebuilt line always held `-sS` and `-O`, which the scanner drops without root; it put `-sS` in front
  of a scan technique chosen in the form, which replaces it; and a web-only scan, which runs no Nmap, still
  got an Nmap command. An e-mail of a scan that ran no port scan has no "Command:" line (#128).
- `PUT /api/settings` refuses a key the settings do not have (400 `unknown_setting`) and a value of the
  wrong type for `nist_api_key` or an `email` or `webhook` field (400 `invalid_setting_type`), and stores
  nothing from that request. `smtp_port` must be a JSON integer from 1 to 65535, not a boolean or numeric
  text. A valid partial update is still merged.
- `install.sh` installs the dependencies from `requirements-locked.txt` by default, so an installation gets the
  lockfile's exact versions instead of the newest ones `pyproject.toml` allows. It no longer upgrades pip,
  setuptools and wheel in the new virtual environment, and builds the package from the checkout into a wheel
  that it then installs. A `REQUIREMENTS_FILE` must now exist and carry a hash for every package; a missing
  one stops the script before it changes anything. Every package comes from a prebuilt wheel
  (`--only-binary=:all:`), so a platform without wheels for a dependency fails instead of compiling it.
- When the dashboard starts, unknown keys in the settings file (such as ones an earlier release stored)
  are dropped, a wrong-typed `nist_api_key`, `language` or `email` or `webhook` field takes its default,
  and a copy of the file is kept beside it. A non-boolean `offline_mode` or `update_auto_check`, or an
  `email` or `webhook` value that is not an object, still starts the dashboard with offline mode on.

### Security changes

- Each parallel local lookup opens its own read-only connection to the vulnerability database. A lookup
  whose connection finds a database other than the scan's snapshot (on POSIX, one an update put in place
  since the scan opened it) runs again on the scan's own connection, so a scan never mixes records from two
  databases. The memory bound on the
  records a search reads (256 MiB) now applies to each of up to four searches at once.
- No security impact. Keyword searches read the same local database through the same read-only snapshot,
  parameterized queries and size limits; a copied database's `descriptions` table now decides which records
  a keyword search returns, as its `cves` descriptions did before, and a description that is not text still
  makes the search fail as an unusable database.
- The dashboard and `auto` CLI scans now download NVD feed updates without an explicit request, from the
  same official HTTPS feeds with the same size and SHA-256 checks as `--update-vuln-db`. They never do in
  offline mode, with `--vuln-source online` or `offline`, or while a dashboard scan runs; the dashboard
  tries at most once an hour, and a failed update keeps the previous database. A copied database sets
  its own update time, so `auto` treats one without a time zone, or ahead of now, as not fresh: it cannot
  keep scans off NVD by claiming a future date.
- A third stored secret, `AUR_SSH_PRIVATE_KEY`, lives only in the `aur` environment. Only the AUR `push` job
  reads it; that job checks out no code, pins the AUR SSH host key and runs only `git`. The package is built
  and smoke-tested beforehand in a separate job that holds no secret, and `makepkg` checks the sdist
  downloaded from PyPI against the digest PyPI reports. That build job installs Arch packages from the
  signed Arch repositories, which cannot be hash-pinned.
- Session recovery keeps the existing sign-in and CSRF requirements.
- No security impact. The change removes a false XSS candidate from scan results and keeps reporting a
  payload reflected raw inside an existing inline script; the target's response is parsed as before and no
  new request is sent.
- No security impact. The configured delay is now kept against slow targets, so a scan sends requests
  less often than before, never more often.
- No security impact. The e-mail goes to the same recipients and the command lines come from the scan's own
  Nmap XML; they name the hosts that were scanned, which the e-mail's host sections already list, and not
  the path of the Nmap executable.
- Settings input is validated with an allowlist of keys and types. No security impact: only a signed-in
  operator could store the extra keys and values.
- `install.sh` downloads only packages whose hashes are pinned in the checkout: the dependencies with
  `--require-hashes` from `REQUIREMENTS_FILE`, and the `poetry-core` build backend from the new
  `packaging/requirements-install.txt`; the package's wheel is built without build isolation, so pip fetches
  no unpinned build tools. Before, it took the newest pip, setuptools and wheel without a hash check, fetched
  the pinned `poetry-core` without one, and, unless `REQUIREMENTS_FILE=requirements-locked.txt` was set,
  the newest dependency releases `pyproject.toml` allows without one. This clears OpenSSF Scorecard's Pinned-Dependencies warnings for
  `install.sh`.
- No security impact. The ZAP baseline job reads the dashboard's CSRF token with `jq` instead of piping the
  response to `python`, which Scorecard counted as running downloaded code.

## [2.10.0] - 2026-11-26

### Functional changes

- `-nt/--noise-timeout`, `-ht/--host-timeout` and `-rpesp/--report-email-server-port` reject an
  out-of-range value on the command line instead of failing later. The config loader already
  refused a negative timeout and a port outside 1–65535; the command line parsed them as plain
  integers, so `-m noise -nt -5` started the noise processes and then raised `ValueError` from
  `sleep()`, and `-rpesp 0` was only rejected when the report was sent. Each value is now a usage
  error (exit status 2) where it is typed.
- A malformed discovery target — an unmatched quote such as `-t "O'Reilly"`, or a host file line
  that reads as an Nmap option such as `-iL other.txt` — now ends the run with the validation
  message (`Error: ...`), the way a port scan failure already did, instead of a `ValueError`
  traceback during host discovery or noise mode.
- Resuming an offline dashboard scan no longer adds another `-n` to the job's stored Nmap flags
  (`config.nmap_flags` in `/api/scans`) each time, and Nmap still gets one `-n` on every run.
- The `--create-config` / `--daemon-install` wizard no longer says the host file overrides the
  target. The prompt now reads "Leave empty for none - ignored when a target is set", which is
  what the scanner does (`InitArgsTarget` reads the host file only when no target is given). The
  Turkish catalog entry is reviewed and no longer fuzzy.
- A web scan that reaches its request budget still reports the response header and cookie
  advisories (the "headers" check). They read only the first response and used to run last, so
  a scan whose crawl or injection checks used up `request_budget` ended without them. They now
  run before the active stages.
- `--daemon-install` exits with status 1 when the service was not installed: not root on Linux, an
  installation the root service must not use, a configuration that was not written, a unit file that
  could not be written, or a failing `systemctl`. It exited with status 0 in every case, so a
  provisioning script could not tell. A complete installation still exits with status 0.
- A CLI scan keeps its recorded output when Nmap fails on a later host. `PortScan` ended the run with
  `SystemExit`, which skipped the "saving the output recorded so far" step that an NVD failure already
  had, so the results of the hosts scanned before the failure were lost. A target or option that
  validation refuses still ends the run with its message and saves nothing.
- The email report is sent with the `-rpef/--report-email-from` address as SMTP envelope sender, not
  with the login name. A provider whose login is not a mailbox (an API-key user name) refuses the login
  name as sender, and the option changed only the `From:` header. Without the option the From address
  is the login address, as before.
- The CLI shows a host's details (MAC address, vendor, OS, accuracy, type) when either the MAC address
  or the OS is known. It required both, so a routed target, which has no MAC address, never showed its
  detected OS.
- `--check-update`, `--apply-update` and the dashboard's update check order a pre-release before its
  release: `2.9.3rc1` (or a `v2.9.3-rc.1` tag) is older than `2.9.3`. Every number in the text used to
  count, which made the pre-release newer, so an installed pre-release was told it was up to date when
  its final release was out.
- The web-check warning for a truncated response names the limit the scan ran with (`max_response_kb`,
  for example "exceeded 64 KiB") instead of always saying 1 MiB.
- A local vulnerability database whose `metadata` values are not text is reported as unusable ("Local
  vulnerability database is unreadable or incomplete"), and a CVSS score in a record counts only when
  it is a number from 0 to 10; any other value leaves the finding without a score (`UNKNOWN`, 0.0).
- The daemon log `/var/log/autopwn-daemon.log` is created with mode 0600 and `--daemon-install` sets an
  existing log to 0600. Read it as root (`sudo tail -f /var/log/autopwn-daemon.log`).
- The dashboard answers HTTP 413 to a request body larger than 1 MiB, before parsing it. Sign-in and the
  account route keep their limit of 4,096 bytes; the other routes had none. Every route takes a small
  JSON object, so no request the page sends comes near the limit.
- Online NVD lookups wait longer before a retry: for the `Retry-After` of a 429 or 403 answer, or for a
  pause that doubles with each try (1 s then 2 s with an API key, 8 s then 16 s without), at most 30
  seconds. The three tries were 0.1 s apart with a key, so one rate-limit answer used them all up and
  the scan fell back to the local database or stopped. A record that cannot be parsed fails the lookup
  at once instead of being requested three times.
- Online NVD lookups leave out rejected CVEs (the API's `noRejected` parameter), which have no
  applicability data and could only be reported through a product name in their text. The local
  database still holds the rejected records of the NVD feeds, so an offline lookup can return one.
- An NVD answer that is a redirect is a failed request and is not followed.
- `GET /api/scans` counts each job's hosts, ports and CVEs without copying them; the totals are the same.
- Release notes end with a generated Contributors section: each contributor's pull requests merged since the
  previous release, the first-time contributors and the compare link (`scripts/release_assets.py`, from the
  merge commits). A changelog section that has its own `### Contributors` keeps it.
- CI: pull requests from forks get the `CodeQL` check. `codeql-upload.yml` looked the pull request up through
  GitHub's commit-to-pull-request API, which returns nothing for the head of an open fork pull request, so a
  fork's results were never uploaded (and OpenSSF Scorecard counted those commits as not scanned). It now
  lists the open pull requests of the run's head owner and branch.
- CI: the `Tests (ubuntu-latest)` and `Tests (macos-latest)` workflow (`tests.yml`, an import check and a scan
  of `127.0.0.1`) is removed. The `test` job, the wheel smoke installs on Python 3.11 and 3.14 and the binary
  smoke tests remain; no job installs `requirements.txt` with pip or runs a source checkout on macOS any more. The `Independent human approval` workflows (`human-review*.yml`) are removed: branch
  protection on `main` enforces the same non-author approval of the latest push.
- CI: the `test` job runs pytest on every CPU of the runner (`pytest -n auto`) through the new dev dependency
  `pytest-xdist` 3.8.0 (with `execnet` 2.1.2); branch coverage is combined across the workers and still has
  to reach 80%. The suite ran in about six minutes on one CPU.
- CI: every JavaScript action runs on Node.js 24, which removes GitHub's Node.js 20 deprecation warnings. The
  pins move to `actions/checkout` v7.0.1, `actions/cache` v6.1.0, `actions/setup-python` v7.1.0,
  `actions/upload-artifact` v7.0.2, `actions/download-artifact` v8.0.2, `actions/github-script` v9.0.0,
  `docker/build-push-action` v7.4.0, `docker/login-action` v4.8.0, `docker/setup-buildx-action` v4.4.1,
  `docker/setup-qemu-action` v4.4.0, and the Scorecard workflow's `github/codeql-action/upload-sarif` from v3 to
  v4.39.0, each by full commit SHA. None of the inputs these workflows use was removed.
- CI: ClusterFuzzLite builds the four Atheris harnesses in parallel (each PyInstaller build in its own work
  directory) and fuzzes with every core of the runner (`parallel-fuzzing`) for 120 seconds instead of one core
  for 180 seconds.

### Security changes

- No security impact. This is an operator-facing input check on values the operator supplies; the
  rejected values are the ones the INI path already refused, and no new input reaches the scanner.
- No security impact. The change only reports the `ValueError` that target validation already
  raised for the operator's own target list; no new input reaches the scanner.
- No security impact. The change only stops writing the offline `-n` back into the stored scan
  settings.
- No security impact. Only the wording of a wizard prompt (and its Turkish translation) changes; the
  precedence of target over host file is unchanged.
- Low security impact, positive. Missing security headers and cookie flags are no longer silently
  left out of a budget-limited scan; no extra request is sent.
- AUTOPWN-SA-2026-018 (follow-up, low, availability only): a vulnerability database copied from another
  machine could still stop the dashboard's lists and status. A record whose CVSS score was `NaN` or
  `Infinity` (both valid for Python's JSON parser) was returned as a bare `NaN` in `GET /api/hosts`, which
  a browser rejects, and a file whose `metadata` values were not text made
  `GET /api/vulnerability-database` and a scan start answer HTTP 500 and ended a CLI scan in a traceback.
  A score that is not a number from 0 to 10 is now ignored, and such a file is reported as an unusable
  database; see the advisory.
- Hardening of `--daemon-install`, with no advisory: `/var/log/autopwn-daemon.log` holds the scan output
  (hosts, ports, CVEs) and was created with mode 0664, readable by every local account; it is now created
  with mode 0600, and each install sets an existing log to 0600. The installer also reads the wizard's
  configuration back from the working directory only if it is still a regular file of the installing
  user, opened without following a symlink, so a file that another account placed there under that name
  (possible when root runs the installer in a directory that account can write to) is not installed as the
  root service's configuration.
- No security impact for the other functional changes above (exit status, saved output, envelope sender,
  host details, pre-release ordering, warning text).
- Hardening, with no advisory:
  - The dashboard bounds every request body (1 MiB; 4,096 bytes for sign-in and the account route).
    Only a signed-in client reached the unbounded routes, since a request without a session is answered
    401 before its body is read, so this limits what a session can make the server hold in memory.
  - NVD requests no longer follow redirects. `requests` keeps a custom header when a redirect names
    another host, so a redirect would have carried the `apiKey` header to that host. The NVD is reached
    over verified HTTPS, so this needs the NVD itself (or a host in front of it) to send the redirect.
  - The local vulnerability database is read through a connection with `PRAGMA query_only` on and
    `PRAGMA trusted_schema` off, in addition to the read-only open mode: nothing is written through it,
    and views or triggers in a copied file cannot call SQL functions or virtual tables with side effects
    (SQLite 3.31 or newer). A copied file can still define its own views, so the AUTOPWN-SA-2026-018
    residual about the file's structure is unchanged.
- No security impact for the retry pauses, the left-out rejected CVEs and the job counts.
- Release notes: no security impact. The Contributors section is built offline from the merge commits; a pull
  request title is written as inert Markdown (no HTML, no link, and an `@name` in code so it notifies nobody).
- CodeQL for forks: the upload handler keeps every check of the pull request's live state (open, targets
  `main`, same head commit and branch, test merge commit equal to the analyzed one) and gains no permission.
- Review and test workflows: the non-author human approval is unchanged as a control but is now enforced only
  by branch protection (one approval, stale approvals dismissed, approval of the latest push required,
  administrators included); `GITHUB_TOKEN` cannot approve pull requests. Removing the workflows also removes a
  `workflow_run` handler that held `actions: write`.
- Action updates: no security impact. Every action stays pinned by full commit SHA with the same inputs and
  permissions. `actions/download-artifact` v8 now fails on an artifact whose digest does not match instead of
  warning, and `actions/checkout` v7 refuses to check out a fork's pull request in `pull_request_target` and
  `workflow_run` workflows (none of ours does).
- ClusterFuzzLite: no security impact. The same harnesses, seeds and hash-pinned dependencies are built; each
  fuzzer now gets more executions in less time.
- `pytest-xdist`: no security impact. It is a dev-group dependency used only to run the tests; it is not in the
  package, the image or the binaries, and the Security policy scans it with the rest of `poetry.lock`.

## [2.9.2] - 2026-11-22

### Functional changes

- A dashboard settings file that exists but cannot be loaded (not JSON, `email` or `webhook` not an object,
  `offline_mode` or `update_auto_check` not a boolean) now starts the dashboard with offline mode on, keeps the file
  in place and keeps a copy beside it as `web_ui_settings.json.corrupt-<UTC timestamp>`. Turning offline mode off in
  Settings saves a valid file. A missing settings file still starts with offline mode off.
- Saving dashboard settings replaces the settings that running requests and scans read with a new copy instead of
  emptying and refilling the shared one, so a request that reads a setting during a save gets either the old value
  or the new one.
- The dashboard's host discovery, port scan and CVE lookup failure lines, and the scheduler's failure line, name the
  class of the exception instead of quoting its text (`[-] Port scan failed for 192.0.2.1 (RuntimeError).`). A
  scheduled scan that started before saving its schedule failed is reported as started, no longer as skipped.

### Security changes

- AUTOPWN-SA-2026-022: an unreadable dashboard settings file no longer turns offline mode off, and the next save no
  longer destroys the only copy of the stored NVD key, SMTP password and webhook URL. The server log line for such a
  file is fixed text that names the kept copy, without the exception text or a traceback.
- AUTOPWN-SA-2026-023: A scan that started while dashboard settings were being saved could read offline mode as
  off and run online CVE lookups and Nmap without `-n`, and a notification sent then could be skipped. The window
  was a few bytecodes long and has not been observed (the regression test shows the in-place change, not a lost
  race); a dashboard started with `--web --offline` was not affected. Affects 2.5.0 through 2.9.1.
- AUTOPWN-SA-2026-024: the dashboard's job log (`/api/log`, the event stream) and its server log no longer carry
  exception text from host discovery, port scans, CVE lookups, the scheduler or vulnerability database updates,
  which could quote Nmap's standard error, file paths, host names or a URL; they carry fixed text and the
  exception class.

## [2.9.1] - 2026-11-15

### Functional changes

- **Breaking:** AutoPWN Suite now needs Python 3.11.5 or newer; Python 3.10 is no longer supported. Python 3.10
  reached upstream end of life in October 2026, and the `soupsieve` releases that fix the advisories in the security
  notes require Python 3.11.5. On Python 3.10, `pip` and `pipx` keep resolving 2.9.0, the last release that supports
  it, and `install.sh` stops before it touches an existing installation. The Docker image and the standalone binaries
  bundle Python 3.13 and are unaffected. The `Tests (...)` and install smoke checks run on Python 3.11 instead of 3.10.
- Update the locked `soupsieve`, the CSS selector library that `beautifulsoup4` depends on, from 2.9 to 4.1
  (`poetry.lock` and the `requirements-locked.txt` exported from it), which the container image and the standalone
  binaries carry. The development-only backports `tomli` and `exceptiongroup`, which only Python 3.10 needed, leave
  the lock, and `scripts/export_locked_requirements.py` reads the lock with the standard library's `tomllib` only.
- The macOS arm64 standalone binary is built on the `macos-15` GitHub-hosted runner. GitHub retired the `macos-14`
  image on 2 November 2026, so the `Standalone binaries / macos-arm64` job was cancelled at start, and the release
  workflow, whose push and signing jobs need every binary, would have stopped before publishing. The job and check
  names are unchanged. The runner does not set the binary's minimum macOS version: that comes from the pinned
  interpreter, the wheels chosen by fixed platform tags and the PyInstaller bootloader.
- `--apply-update` verifies the release before moving the checkout. It downloads the release's
  `release-manifest.json` and its Sigstore bundle, checks the signature against this repository's release workflow,
  and refuses the update unless the manifest names the same commit the tag points at. `--update-channel commit` is
  unaffected, because `main` has no release manifest.
- `sigstore`, which that check needs, is the optional `update` extra, because only a git checkout runs the check:
  pip, pipx and `install.sh` installations update from PyPI, and the Docker image and the standalone binaries do not
  update themselves. `requirements.txt` still lists it, so a checkout installed with `pip install -r requirements.txt` has it;
  a Poetry development environment gets it with `poetry install --extras update`. A checkout without it refuses
  `--apply-update` with the new `update_extra_missing` error, which names both commands, instead of reporting the
  release as unverified. `scripts/export_locked_requirements.py` leaves out the packages only an extra needs, so
  `requirements-locked.txt`, the Docker image and the standalone binaries carry none of the extra's packages
  (`sigstore`, `tuf`, `pydantic`, `dnspython` and the rest). The only change in that runtime set since 2.9.0 is
  `typing-extensions` 4.13.2 to 4.16.0, the version the shared lock resolves because `sigstore-models` needs it. The
  required `test` check installs the extra.
- `install.sh` installs the package with its own declared dependencies by default instead of `requirements.txt`
  first, so its installations leave the `update` extra out as well. `REQUIREMENTS_FILE` still installs a
  dependency file before the package (`requirements-locked.txt` for hash-verified, lockfile-exact installs).

### Security changes

- `soupsieve` 4.1 fixes four denial-of-service advisories in compiling or matching CSS selectors:
  GHSA-mmhr-3c5m-f64f (CVE-2026-126190, high: polynomial time in the descendant combinator), GHSA-6655-6qjp-jx7x
  (CVE-2026-126191, high: exponential backtracking in selector compilation), GHSA-4j63-6c4x-wfg4 (CVE-2026-126192,
  medium: quadratic time for a general sibling combinator inside `:has()`) and GHSA-7g44-g9rc-x53w (CVE-2026-126193,
  medium: uncontrolled recursion on nested pseudo-classes). The pinned 2.9 is affected by all four, and no release
  that fixes the last three supports Python 3.10. AutoPWN Suite parses target HTML with Beautiful Soup but finds
  elements by tag name and never compiles a CSS selector, so there is no known impact on scans; the update keeps the
  locked dependencies free of known advisories, which the required Security policy check enforces. A `pip` or `pipx`
  install resolves its own `soupsieve`: upgrade it (`pip install --upgrade soupsieve`) if your environment kept an
  older one.
- The macOS runner change has no security impact: the job keeps its read-only permissions, and the macOS binary is
  still built twice from the same hash-pinned inputs and must come out identical.
- A moved or forged release tag no longer decides what `--apply-update` installs. Previously the tag's target was
  trusted as-is; now the attested build pins it, so pointing a tag at another commit makes the update refuse rather
  than install. Missing, unreadable, unsigned, or mismatched manifests are all refusals, and the updater still
  refuses entirely in offline mode.
- `sigstore`, which verifies that signature, and its dependencies are the optional `update` extra. The Docker image,
  the standalone binaries and pip, pipx and `install.sh` installations of the package ship none of them, which keeps
  code they never run out of the published artifacts. A git checkout without the extra cannot verify a release, so
  it refuses the update rather than skip the check. The Security policy still scans the extra's packages, because it scans the whole `poetry.lock`.
  Installing the extra in the `test` job, which keeps the real Sigstore bundle parser under test, gives the job no
  new permission or secret, so it has no security impact.

## [2.9.0] - 2026-10-29

### Functional changes

- Vulnerability lookups report far more of the CVEs that affect a detected service and far fewer that do not.
  A keyword now names the product the way NVD does (Nmap's `Apache httpd`, `Samba smbd`, `Exim smtpd`,
  `PostgreSQL DB`, `Redis key-value store`, `MiniServ` and the like become `Apache HTTP Server`, `Samba`,
  `Exim`, `PostgreSQL`, `Redis`, `Webmin`) with its upstream release (`9.4.18.v20190429` becomes `9.4.18`,
  `8.14.4/8.14.4` becomes `8.14.4`, dnsmasq's `2.93+30` becomes `2.93`, BIND's `9.11.5-P4` keeps its patch
  level, and a MariaDB server that answers as MySQL is searched as MariaDB). The product is searched, and a CVE is
  kept when NVD's CPE applicability marks the detected release vulnerable. A CVE whose applicability says nothing
  about versions (NVD has not analyzed it, or lists only "every version" of the product, as many old records do)
  is kept only when its description names the release, so a 2008 advisory no longer appears for every later
  release. Before, a CVE was found only when its description contained the exact release, so most CVEs described
  with a range ("before 2.4.52") were missed. A version that names no single release (`3.X - 4.X`, a bare major
  version such as Samba's `4`, `2.0.0 or later`, `3.0 or 3.1`, `protocol 3.3`, Tomcat's Coyote `1.1`) is no
  longer searched. Only application CPEs name a service, so `OpenBSD ftpd` or `Android ftpd` no longer gets the
  operating system's CVEs, and a role word stays where the bare name would be an operating system, a vendor or
  another product (`Hydra httpd`, `Microsoft ftpd`). Pre-releases (`9.0.0-M1`, `1.0 beta 2`) sort before their
  release, and a version cut short (Apache's `2.4`) gets only the CVEs of every release it may be. A CVE whose
  description says the detected release, or an earlier build of it, fixed that product is not reported (OpenSSH
  `4.4p1` and CVE-2006-5051, ProFTPD `1.3.3c` and CVE-2010-4221, BIND `9.10.3-P4` and CVE-2015-8000); a release
  that starts a range ("1.0.2 before 1.0.2e"), belongs to another product ("Tera Term before 5.1") or is followed
  by a vendor's build ("before 8.0 HP2") is not read as the fix. Portable OpenSSH is matched to the releases a
  record lists, so `9.8p1` no longer gets CVE-2024-6387. On a simulated set of 51 Nmap
  fingerprints scored against NVD's applicability data, the share of affecting CVEs found rose from 2% to 90% and
  the share of reported CVEs that affect the version from 37% to 99.8%; 24 of 25 well-known exploited CVEs (from 6)
  are reported for affected versions and not for fixed ones. Older releases now list many more CVEs, and a
  distribution package with a backported fix is still reported for its upstream release. Not yet handled: a
  same-vendor product that Nmap gives no application CPE can match (Sami FTP and HTTP, see the next entry), a
  service of an operating system or device that Nmap gives no CPE does not get the system's CVEs
  (`Contiki httpd`), and a version a product's banner prints with a date or label (Squid's `2.7.STABLE9`, Jetty's
  dated releases) is matched without it or not searched.
- Vulnerability lookups use the CPEs Nmap reports for each service (`cpe:/a:openbsd:openssh:8.2p1`) to choose
  which NVD records apply to it. A CVE counts for the service only through entries for the product those CPEs
  name: the same vendor and product in any of NVD's spellings (`aol:aol_server` for `aol:aolserver`), also filed
  as an operating system (NVD's `netapp:data_ontap`), or that product, possibly with generic words, under a
  vendor the product's name also gives (`f5:nginx_open_source` for Nmap's `igor_sysoev:nginx`, `oracle:mysql` for
  `mysql:mysql`). FileZilla Server does not get FileZilla client CVEs, Sun iPlanet Messaging Server does not get
  the Web Server's and does get its own, and AOLserver gets the CVEs NVD files as `aol_server`. An operating
  system or device CPE counts only for a service without an application CPE whose name names that system:
  `VxWorks ftpd` with `cpe:/o:windriver:vxworks` is searched as `VxWorks` and gets the CVEs NVD files under VxWorks,
  and NetApp Data ONTAP services get the ones filed under the operating system, while `KarjaSoft Sami ftpd`,
  which Nmap gives only `cpe:/o:microsoft:windows`, gets no Windows CVEs. Without a CPE, or when no search result
  names its product (Nmap's dictionary has names NVD does not use, such as `matt_johnston:dropbear_ssh_server`),
  the product's name decides as described above. The CVEs whose applicability lists the CPE's product, of any
  vendor and without a version, are fetched besides the name search, so a CVE whose description does not name
  the product is found too (HTTP/2 Rapid Reset, CVE-2023-44487, for nginx, Tomcat and Jetty; Zerologon,
  CVE-2020-1472, for Samba); online this is one more NVD query per product (`virtualMatchString`), offline an
  index of the local mirror that a database downloaded before this release gets, from its stored records, at its
  next update; until then a scan that reads it logs a warning once, `--vuln-db-status` advises
  `--update-vuln-db`, and the dashboard's Settings says so beside the database status and shows the **Update**
  badge (`GET /api/vulnerability-database` and the status have `update_recommended` and `update_reason`
  `missing_cpe_index`). A CPE whose product shares no word with the service's name is ignored (`python:python` for
  Werkzeug, `mysql:mysql` for a MariaDB server that answers as MySQL). On the 51-fingerprint set, Nmap's CPEs
  raise the share of affecting CVEs found from 90% to 97% at the same 99.8% precision, with 24 of the 25
  well-known exploited CVEs; on 37 common services checked against a local NVD mirror, the CPE filter alone
  changes the CVEs reported only for the services named here. The CLI's `SearchSploits` takes the scan as
  `scan_result`, and `FindVulnerabilities` and `GenerateKeyword` take a service's CPEs as an optional argument.
- `--apply-update` and the dashboard's **Apply update** now update AutoPWN Suite the way it was installed, not only
  a git checkout. A pipx, uv or pip installation (including `install.sh`'s) is updated to the latest release from
  PyPI with `pipx upgrade`, `uv tool upgrade` or `pip install --upgrade`; `install.sh`'s belongs to root, so it takes
  `sudo autopwn-suite --apply-update`. A standalone binary or the Docker image is told where to download the new
  binary or which `docker compose` command to run, and `--check-update` prints that advice under an available
  update. On Windows a package installation is told the command to run after closing AutoPWN Suite, because
  Windows locks the running program and an update from inside it failed halfway. The dashboard asks for a restart
  after a package update too, and `GET /api/update` reports `install_method`, `can_apply` and `update_command`.

### Security changes

- More of the vulnerabilities a scan should report are reported, and fewer findings are false alarms. Online NVD
  lookups now send only product names, not their versions. CPE applicability from NVD or a copied local database
  is parsed without trusting its shape (`autopwn_suite/cpe_match.py`), and the fixed releases a description names
  are read with bounded, linear-time patterns, both with seeded fuzz coverage. The CPEs Nmap reports for a
  service, some of whose fields Nmap fills from the service's answer, choose which product's CVEs count, so a
  service can steer its findings as its banner already could through the product name; only a part, vendor and
  product of a bounded allowlisted form are read from them, a malformed one is ignored, and the reading has seeded
  fuzz coverage (`tests/unit/test_fuzz_inputs.py`, `scripts/fuzz/fuzz_nmap_xml.py`). Online lookups send NVD the
  product names of detected services and of their Nmap CPEs, never a version, in one more query per product
  that goes through the name search's client, key, pacing and offline gate; offline lookups still read only the
  local database. No other security impact.
- Self-update can now change a pipx, uv or pip installation. It runs the package manager as an argument list
  without a shell, installs wheels only (no package's build code runs), follows only the upstream releases on
  PyPI, never moves back, and passes pip the release version only when the tag is plain dotted numbers (seeded
  fuzz coverage). It trusts PyPI as the first installation did and verifies no signature. The dashboard never runs
  a package manager as root, and on Windows no installation is changed while AutoPWN Suite runs.

## [2.8.1] - 2026-10-24

### Functional changes

- Add an **AutoPWN Suite updates** section to the dashboard's Settings. It checks GitHub for a newer release
  (or the latest commit on `main`) when a dashboard page opens and then at most every 6 hours, shows an
  **Update** badge on the Settings tab when one exists, and on request (after a confirmation) applies it to a
  git checkout, then asks for a restart. A selector chooses the channel, and a **Check for updates
  automatically** switch (setting `update_auto_check`, on by default) turns the automatic checks off. New routes:
  `GET /api/update`, `POST /api/update/check` and `POST /api/update/apply`. The on/off switches and select
  boxes show a keyboard focus outline.
- While an update is applied, and once the dashboard's checkout has moved to another commit (from the dashboard,
  `--apply-update` or git) until it is restarted, the dashboard refuses new scans, resumes and web verifications
  (409 `update_in_progress` or `update_restart_required`) and postpones scheduled scans: an interval schedule
  runs after the restart, a daily or weekly one only within an hour of its time. Running scans continue.
- `--apply-update` reports `Already up to date` instead of `Updated X -> X` when nothing changed, and
  `--check-update --update-channel commit` no longer reports an update for a checkout that already contains the
  branch's latest commit (a branch with local commits on top). When an update changes `pyproject.toml`,
  `poetry.lock`, `requirements.txt` or `requirements-locked.txt`, the CLI and the dashboard say to install the
  dependencies again before restarting.
- Update `setuptools` from 84.0.0 to 84.1.0 in the hash-pinned build tools of the standalone binaries
  (`packaging/requirements-build.txt`). It is a dependency of PyInstaller and is installed only in the
  binary build environment; it is not a dependency of the package.

### Security changes

- `--apply-update` on a detached HEAD no longer moves the checkout back to an older release: it checked out the
  latest release tag even when HEAD was newer than it. Like an update on a branch, it now only moves forward and
  refuses a HEAD that diverged from the tag.
- The dashboard's update routes require sign-in and the CSRF token like every route. A request chooses only the
  channel (`release` or `commit`); the repository stays the server's `AUTOPWN_UPDATE_REPO` or the default and the
  commit channel follows `main`, so a signed-in session cannot make the server fetch another repository or a
  fork's pull-request ref. Both routes refuse in offline mode (and offline mode cannot be switched on while one
  runs), an apply is refused while scans, web verifications or database downloads run, and responses carry a
  stable code and fixed text, never the error's message. The page shows GitHub's text as text and links only to
  `https://github.com/` URLs. The dashboard now contacts `api.github.com` (through the server, over HTTPS with
  certificate verification) without a click, when a page opens and every 6 hours, unless offline mode is on or
  the automatic-check switch is off. A scan started between an update and the restart would have mixed the code the
  process loaded with data files the update changed on disk; the dashboard now refuses such runs until the restart.
- The commit ID that GitHub returns reaches `git` only as a full hexadecimal object name. No new dependency,
  secret, permission or workflow.
- `setuptools` 84.1.0 fixes GHSA-xmj3-9gf7-h52w (low severity: a Windows path escape through
  `namespace_packages.txt` when a wheel is installed as an egg) and a path traversal in
  `setuptools.archive_util` that setuptools' own changelog names GHSA-grgh-hr87-3jpw. The pinned 84.0.0 is in the
  affected range of the first. The project does not use either code path, and a build never installs
  wheels as eggs or extracts untrusted archives, so there is no known impact on the released files; the
  update keeps the pinned build tools free of known advisories, which the release's security policy checks.

## [2.8.0] - 2026-10-21

### Functional changes

- Add localization support (English source, Turkish as the first translated language)
  to both the CLI and the web dashboard: `--lang {en,tr}` (or `--language`) selects the
  CLI/daemon/report language, remembered for later runs; otherwise it follows
  `AUTOPWN_LANG`, then the last explicit choice, then the system locale, then English.
  The dashboard gets its own language selector (including on the sign-in page), backed
  by `localStorage` and a stable `X-App-Language` request header. See
  [docs/INTERNATIONALIZATION.md](docs/INTERNATIONALIZATION.md) for scope, the
  machine-translated/fuzzy-flagged Turkish catalog, and known limitations. Many dashboard
  error and status responses also carry a stable `code` field next to their unchanged English
  text, and CI now checks that the compiled Turkish catalog matches its source.
- CodeQL now runs from workflows (`codeql.yml` and `codeql-upload.yml`) instead of GitHub's default setup,
  which never scans a pull request from a fork, so the required `Analyze (...)` and `CodeQL` checks
  could not report on one. The job names and categories are unchanged. See
  [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md#codeql-for-pull-requests-from-forks).
- Add `--check-update` to check GitHub for a newer AutoPWN Suite and exit, and `--apply-update`
  to actually fast-forward this git checkout to it. Both support release-based
  (`--update-channel release`, default: the latest GitHub release tag) and commit-based
  (`--update-channel commit`: the latest commit on `--update-branch`) comparison. The target
  repo defaults to the upstream `GamehunterKaan/AutoPWN-Suite` and can be overridden with
  `--update-repo OWNER/REPO` or
  `AUTOPWN_UPDATE_REPO`. `--apply-update` requires a git checkout with a clean working tree
  and only fast-forwards, refusing (without changing anything) on uncommitted changes or a
  diverged branch. Neither flag runs automatically during a scan, and both refuse with `--offline`
  (or `--vuln-source offline`). An explicit `--update-channel` is remembered in `update_channel.txt`
  in the data directory. The repository must be written `OWNER/REPO` and the branch must be a plain git
  branch name.
- The dashboard's Vulnerabilities tab sorts CVEs into categories: remote code execution, privilege escalation,
  injection, cross-site scripting, authentication / access control bypass, information disclosure, denial of
  service, memory corruption and other. A strip of chips above the table counts them ("All (13)", "Denial of
  service (4)" and so on) and filters the table to one category; a Category column and the PDF export show them,
  and a polite live region tells a screen reader what pressing a chip did to the table.
  A CVE can have several categories, so the counts can add up to more than the total. The category comes from the
  CWE of the NVD record (online or from the local database) and, when no CWE maps, from phrases in the description;
  the rules are in `autopwn_suite/data/vulnerability_categories.json`. New findings carry a `categories` list;
  scans saved earlier have none and appear only under "All". The command line, the saved reports and the Python
  library are unchanged.
- The release workflows `publish-docker.yml` and `backfill-release-signatures.yml` now retry the image
  `cosign verify` for about two minutes before failing. Docker Hub can list a just-pushed signature late, and
  cosign v3 then reports "no signatures found" (this failed the `sign` job of the v2.7.0 release run once; re-running
  the failed jobs recovered it). `cosign sign` still runs once, and the workflow paths and check names are unchanged.
  The first real run of the retry is the next release.
- The ClusterFuzzLite fuzz harnesses and their seed inputs moved from `fuzz/` to `scripts/fuzz/`. The build
  integration stays in `.clusterfuzzlite/`, which ClusterFuzzLite requires at the repository root. The
  `cflite_pr.yml` path filter and `.clusterfuzzlite/build.sh` follow the move, and the harnesses stay out of the
  product image through `.dockerignore`.
- The ClusterFuzzLite build (`.clusterfuzzlite/build.sh`) no longer runs `pip3 install --no-deps .`: it installs only
  the hash-pinned `requirements-locked.txt`, and the fuzzers use the package from the checkout on the import path,
  as the container image does. The fuzzers cover the same code.
- Update the locked `certifi` from 2025.6.15 to 2026.10.19 (`poetry.lock` and the `requirements-locked.txt` that is
  exported from it), which the container image and the standalone binaries carry. See the security notes.

### Security changes

- CodeQL's analysis of a pull request runs with a read-only token and `build-mode: none`, so no code of the
  pull request runs. A handler from `main` (`codeql-upload.yml`, `security-events: write`) uploads the results
  from an artifact that it checks as data: the file set, a SARIF 2.1.0 log of CodeQL with the expected category,
  and a pull request found through the API whose current test merge commit was analyzed. It checks out no pull
  request code and takes no number, ref or path from the artifact. No new secret, dependency or network access.
- `--check-update` and `--apply-update` are explicit, one-shot commands that never run during a scan
  and refuse with `--offline` or `--vuln-source offline`. They contact `api.github.com` over HTTPS with
  certificate verification.
  `--apply-update` also runs `git fetch` from `https://github.com/OWNER/REPO.git` and
  `git merge --ff-only` as argument lists without a shell, only in a git checkout of this project
  (git's top-level directory must be the package's parent, so a copy inside another repository is
  refused) and on a clean working tree. Text that GitHub returns is printed without control
  characters, and error messages carry fixed text, not exception or git output. The repository, branch
  and release tag names are checked against an allowlist before they reach a URL or `git` (git would
  read a tag that starts with `-` as an option), and a GitHub response of an unexpected shape, such as
  a tag name of thousands of digits, is an error instead of a crash. Updates are not signature-verified,
  so point `--update-repo` or `AUTOPWN_UPDATE_REPO` only at a repository you trust.
- Localization adds no network access or new dependency: catalogs are package data and
  `language.txt` (`en` or `tr`) lives in the data directory, where an unknown value is ignored.
  The language comes from an allowlist (`--lang` choices, `AUTOPWN_LANG`, the dashboard
  `language` setting), the `X-App-Language` header is not acted on, and the sanitizers for
  scanned text and credentials wrap the values inside translated messages.
- Vulnerability categories add no network access, dependency or setting. The CWE IDs and the description come from
  the NVD or from a copied database, so they are untrusted: a CWE ID must match `CWE-` and up to five digits, the
  description is only searched for fixed phrases (no regular expression), and the page ignores any category ID that
  is not in its fixed list.
- Every install in the fuzz build now comes from a hash-pinned file (no pip install of an unhashed directory),
  which clears the OpenSSF Scorecard "Pinned-Dependencies" finding for `.clusterfuzzlite/build.sh`. No security
  impact otherwise.
- `certifi` 2026.10.19 fixes GHSA-6q48-6c7w-9gw2: earlier versions bundle emSign root CAs whose intermediate CA keys
  are compromised, and `certifi` is the CA bundle that `requests` uses to verify HTTPS certificates (the NVD and
  GitHub lookups, notification webhooks and the certificate check of web scans). The lock files, the container image
  and the standalone binaries of this release carry the fixed version. A `pip` or `pipx` install resolves its own
  `certifi`: upgrade it (`pip install --upgrade certifi`) if your environment kept an older one.
- Release signing: no security impact. The image signature is still verified against the same identity, issuer and
  digest, and a verification that never succeeds still fails the step. The retry adds no permission, secret or
  network destination.
- Moving the fuzz harnesses is no security impact: the same harnesses and seeds run in the same job, and they
  stay out of the product image.

## [2.7.0] - 2026-10-19

### Functional changes

- Add installation methods besides a source checkout and Docker. The package is published to
  PyPI, so `pipx install autopwn-suite` (or `uv tool install autopwn-suite`) installs the
  `autopwn-suite` command. Each release also carries standalone single-file binaries for Linux
  (amd64 and arm64), Windows (amd64) and macOS (arm64) that need no Python installation. Nmap is
  still required for network scans and is not bundled; the CLI still offers to install it.
- **Breaking:** the code now lives in the `autopwn_suite` package instead of the top-level
  `modules`, `api` and `autopwn` modules. Use `from autopwn_suite import AutoScanner` (the
  repository-root `api.py` and `autopwn.py` remain as launchers for source checkouts, so
  `python autopwn.py` and `from api import AutoScanner` keep working there). Imports of
  `modules.*` must be changed to `autopwn_suite.*`. `python -m autopwn_suite` also works.
- **Breaking:** the dashboard account, settings, profiles, schedules and the local CVE database
  now default to a per-user directory (`~/.local/share/autopwn-suite`,
  `%LOCALAPPDATA%\autopwn-suite` or `~/Library/Application Support/autopwn-suite`) instead of
  the package directory. `AUTOPWN_DATA_DIR` still overrides it, so the supplied Compose
  deployment is unchanged. Existing files are not migrated: move `web_ui_*.json` and
  `vulnerabilities.sqlite3` from the old `modules/` directory (for installs made with
  `install.sh`, `/opt/autopwn-suite/modules/`), or set `AUTOPWN_DATA_DIR` to that directory.
  The root-owned daemon uses the root account's directory unless `AUTOPWN_DATA_DIR` is set.
- `install.sh` now creates the virtual environment, installs the dependencies and installs the
  package from the checkout instead of copying the source tree to `/opt/autopwn-suite`, and
  `$BINDIR/autopwn-suite` is a link to the command in that environment rather than a wrapper
  script. `PREFIX`, `BINDIR`, `APPDIR`, `DESTDIR`, `PYTHON` and `REQUIREMENTS_FILE` keep working;
  with `DESTDIR` the source is staged in `$APPDIR/src`.
- `--daemon-install` no longer copies source files or builds its own virtual environment. The
  systemd unit starts the installation that ran it (`python -m autopwn_suite`, or the standalone
  binary) with the configuration kept in `/opt/autopwn-suite/autopwn-daemon.conf`; run it from an
  installed copy. It now refuses to install unless that installation is root-owned (see Security
  changes), so a pipx or user-owned virtual environment is rejected. A daemon installed by 2.6.x or
  earlier keeps running its own copy of the old source until you run `sudo autopwn-suite --daemon-install`
  once more (it asks for the configuration again) and restart the service; `install.sh` now warns when
  it finds such a service (`SYSTEMDDIR` names the directory it checks).
- Remove the `test` and `tests` Poetry scripts, which a published package would have installed as
  commands on every user's PATH. Run the tests with `poetry run pytest`.
- Build the wheel and the standalone binaries on every pull request and run an install smoke test
  (`scripts/smoke_install.py`) on Linux, macOS and Windows.
- Link the documents and screenshots in `README.md` with absolute GitHub URLs. PyPI shows the README
  as the project description and cannot resolve relative paths, and a published description cannot be
  edited.
- Interactive confirmations accept "no" and "yes" (any case, surrounding spaces ignored) and ask
  again after an unrecognized answer, instead of treating everything except a bare "n" as yes. The
  Nmap install prompt now shows `[Y/n]`.
- Service banners, NVD descriptions and Exploit-DB metadata that look like Rich markup (for example
  `[/bold]`) are printed literally instead of aborting the CLI scan or failing the dashboard job.
- A host that hits `--host-timeout` is reported as timed out with incomplete port coverage by the
  CLI log and the Python API (`timedout: True` on that host's result) instead of looking like a host
  with no open ports.
- Dashboard scans (and profiles and schedules) run without root no longer make Nmap quit with
  "requires root privileges": raw-socket scan techniques and `-O` are dropped with a log warning
  and Nmap's unprivileged connect scan is used.
- Online NVD lookups are cached for one hour instead of for the life of the process, so long-running
  dashboards and scheduled scans see newly published CVEs. The cache is thread-safe.
- With `--vuln-source auto`, the requested email or webhook report is still sent when NVD is
  unavailable and the scan falls back to the local database. `--offline` and `--vuln-source
  offline` still send none.
- On Windows the CLI no longer fails with `UnicodeEncodeError` when its output is redirected or
  piped; redirected output is written as UTF-8. This matters for the `pipx` and `pip` installs.
- `--create-config` and `--daemon-install` no longer crash when a password, API key or URL contains
  `%`.
- Directory and exposed-file discovery also runs under the path you asked for when the target
  redirects elsewhere (for example `/` to `/index.php` or `/en/`), so root files such as `/.env`
  and `/.git/HEAD` are no longer skipped. A landing page that is a file (`/index.php`) scopes
  discovery to its directory. A deliberate sub-path target such as `http://host/app/` still scopes
  discovery to `/app/`.
- The dashboard shows an invalid or rejected scan target, a failed Start Scan request and a failed
  Stop in a toast as well as in the Terminal tab.
- The dashboard shows every log line exactly once, also across a page load and a reconnect. Log
  entries carry an increasing id; `GET /api/events` resumes after the id in `Last-Event-ID` (a browser
  reconnect) or in the `after` query parameter (the first connection, after `GET /api/log`), and without
  a resume point it still sends only entries added after the connection opens. The terminal keeps the
  newest 2000 lines. The page reopens the stream, with a pause that grows from 1 to 30 seconds, after the
  browser gave up on it following an HTTP error such as a proxy restart.
- `install.sh` checks that `PYTHON` is 3.10 or newer and can create virtual environments before it
  changes anything, sets the existing environment aside while the new one is built, and restores it
  if the build fails or the script is interrupted, so a failed upgrade (no network, no matching
  wheel, no `python3-venv`) leaves the working installation and its command link in place.
- `install.sh` no longer aborts, or leaves a nested copy, when `DESTDIR` is inside the checkout (for
  example `DESTDIR="$PWD/pkgroot"` or `debian/tmp`); that directory is left out of the staged source.
- The Docker documentation says that a port published from Docker's bridge network reaches the
  dashboard from the bridge gateway, not from loopback, so signing in over plain HTTP needs
  `--network host` with `AUTOPWN_WEB_HOST=127.0.0.1` (as `docker-compose.yml` does) or a TLS
  reverse proxy that keeps `Host` with `AUTOPWN_WEB_SECURE_COOKIE=1`.
- IPv6 targets are scanned: Nmap's `-6` is added when every target is an IPv6 address or prefix, instead
  of reporting an up host as offline or finding no hosts. One Nmap run cannot scan both address families,
  so a mixed list must be split, and as root an evade-mode scan (`-f`) of IPv6 targets stops with Nmap's
  own error.
- Generated report file names contain only letters, digits, `.`, `_` and `-` (other characters of the
  target become `_`, at most 100 characters), so scans of `192.168.*.*`, IPv6 addresses or `host:port`
  targets can save their report on Windows.
- Noise mode ends each host's Nmap process when the noise duration passes or the scan is interrupted (it
  used to leave `nmap -A -T 5` running) and samples at most 32 live hosts, with a log warning on a larger
  network.
- A missing or unreadable `-c` config file, a declined Nmap install and a failed `winget` install exit with
  status 1 instead of 0. The Nmap install offer runs `brew install nmap` without `sudo` on macOS, reports a
  missing `sudo` instead of a traceback, never prompts under `-y` and stops with status 1 when the
  installation fails. `--version` and `--help` no longer crash when the per-user data directory cannot be
  created, and `--web-port` and `AUTOPWN_WEB_PORT` are validated (1 to 65535) with a usage error instead of
  a traceback.
- `api.txt` and the `AUTOPWN_*_FILE` credential files ignore a leading UTF-8 byte order mark (written by
  Windows PowerShell), and `api.txt` ignores spaces around the key. In the Python API an `AutoScanner`
  `nmap_args` list keeps every item as one Nmap argument, so values with spaces or Windows paths are not
  split.
- The dashboard rejects Nmap options that name an output, input or data file (`-oN`, `-oG`, `-oS`, `-oM`,
  `-oX`, `-oA`, `-o`, `-m`, `-iL`, `-i`, `--excludefile`, `--datadir`, `--servicedb`, `--versiondb`,
  `--stylesheet`, `--resume` and `--append-output`) with HTTP 400 in any spelling, abbreviation or
  short-option cluster. Single-dash spellings of long options that start with `o`, `i` or `m`, such as
  `-max-retries`, are refused too: write long options with `--`. A profile or schedule stored with such an
  option has to be edited before it can be changed: until then `PUT /api/profiles/<id>` answers 400, and a
  schedule that uses it is disabled when it next comes due (enable it again after the edit).
- When NVD lookups fail and no local vulnerability database is ready, the scan stops with exit status 1 and
  a message that names both failures. A scan that stops on a runtime error during lookup or host discovery
  (for example a failed Nmap host discovery) saves the output recorded so far instead of discarding it,
  and the reason is still the exit message on stderr; a failed Nmap port scan still ends the scan without
  saving. A saved partial report goes to the usual output file, so it replaces an earlier report with the
  same name.
- Vulnerability database updates retry each feed request up to three times on network errors, 429 and 5xx
  answers instead of discarding the whole download, and skip a newest-year feed that NVD has not published
  yet (404) when that year was never indexed: the last message names the year, and the database lacks that
  year's CVEs until a later update indexes them. An update removes the staging file and SQLite journal that
  an earlier, hard-killed update of the same database left behind (staging files of earlier releases have a
  different name and have to be deleted by hand), including for a database whose file name is not valid
  UTF-8 on POSIX.
- On Windows, an update that cannot replace the mirror because a running scan or another program has it
  open stops before downloading when a scan is already running, keeps the previous database and asks you to
  close running scans (the dashboard no longer blames the connection). A scan that opens the database during
  the download blocks the final replace, which is retried for a few seconds before the download is
  discarded. A read-only database file is reported the same way and the message asks you to make it
  writable. `--vuln-db` and the dashboard also accept a database on a UNC (network share) path.
- A CVE that NVD scores with CVSS v4 reports the exploitability sub-score of the newest older CVSS version
  that has one instead of 0.0 (each keeps its own scale: up to 3.9 for v3, up to 10.0 for v2); 0.0 now
  means that no sub-score is available.
- A vulnerability database copied from another machine with malformed or oversized records makes the lookup
  fail with "database coverage is incomplete" instead of crashing the scan.
- A daemon whose host discovery finds nothing waits for its next scan interval (and sends no empty report
  and writes no empty output file) instead of exiting, which made systemd restart it and repeat the
  discovery every five seconds.
- `--daemon-install` and `--create-config` ask again for a scan speed outside 0-5, a negative scan interval
  or host timeout, an email port outside 1-65535, an output type other than html, txt or svg (in any letter
  case) and an empty webhook URL, instead of writing a configuration that makes the daemon exit and restart
  every five seconds. `--daemon-install` checks that the installation is usable before it asks its
  questions (a source checkout started with `python autopwn.py` and pipx environments are refused; the
  README no longer recommends pipx for the daemon) and restarts the service when it runs again, so a new
  configuration, or a release 2.6 daemon, moves onto the installed program.
- `--daemon-uninstall` stops and disables the service and removes its unit file and
  `/opt/autopwn-suite/autopwn-daemon.conf` (as root on Linux; it exits 1 otherwise or when a file cannot be
  removed); before it only printed the banner. The program, the log file and other files in
  `/opt/autopwn-suite` stay. `uninstall.sh` no longer stops at a failing `systemctl daemon-reload` (no
  running systemd, as in a container).
- `install.sh` run as root hands the application directory to root (also when an earlier run as a normal
  user created it), so `--daemon-install` accepts it; run as a normal user it says that the installation
  belongs to that user. A second run as a normal user no longer fails at the command link when `BINDIR`
  belongs to root.
- The standalone Linux binary starts Nmap, `ip`, `systemctl` and the package manager that installs Nmap
  with the library path it was launched with, not the one that points into its unpacked bundle, so they load
  the system's libraries. The container exits on SIGTERM, so `docker stop` and `docker compose down` return
  at once instead of after Docker's ten second kill timeout.
- A completed dashboard scan releases its Nmap results and lookup caches (a /24 scanned with `-sV -O` held
  about 15 MB per job, up to 100 finished jobs); stopped, partial and failed scans keep them for Resume.
  `GET /api/scans` no longer answers HTTP 500 when a scan thread updates the job configuration at the same
  moment, and `HEAD /api/events` no longer leaves an event-stream subscriber behind.
- A dashboard scan that falls back to the local database because NVD is unreachable still runs its web
  checks, sends its email and webhook notifications and allows Verify evidence; only an offline mode you
  chose (CLI `--offline`, the Settings toggle or the scan's own offline source) skips them.
- Schedules: a schedule does not start a new scan while the one it started last is still running or
  stopping (it logs one skip). Editing a profile disables the schedules that no longer fit it, and a due
  schedule that fails validation is disabled and logged once, in the dashboard log and as a one-line
  server-log warning with the schedule id, instead of failing every minute; `PUT /api/schedules/<id>` with
  `{"enabled": false}` switches any schedule off. A daily or weekly schedule whose time was missed by a
  restart, suspend or slow check still runs once when the check comes within an hour of that time, but not
  for a time that passed before the schedule was created, enabled again or retimed. In offline mode a
  scheduled scan with web checks is skipped with one log line (as a manual start is refused with 409)
  instead of finishing as an empty "completed" scan. A hand-edited schedule time that cannot be converted to
  UTC is ignored.
- A profiles or schedules file the dashboard cannot load is logged and kept as `<name>.corrupt-<timestamp>`
  (one copy of an identical file) instead of being overwritten by the next save, and one invalid entry no
  longer discards the valid ones. On Windows `--web-reset-account` and account changes retry for about a
  second when the running dashboard has the account file open instead of failing with `PermissionError`.
  The README says that a TLS reverse proxy must pass the `Host` header through, or sign-in is refused as
  cross-origin.
- Sign-in: a lone-surrogate username is rejected with 401 like any wrong username instead of failing with
  HTTP 500, and a request body of deeply nested JSON is handled as malformed JSON by every dashboard route
  instead of failing with HTTP 500.
- Web checks no longer stall on hostile targets: the reflected-XSS check and the downloadable PoC's HTML
  parser read deeply nested pages in time proportional to their size, directory-listing detection reads
  only the start of the first few headings, response-body comparisons (boolean SQL injection, directory
  discovery, the PoC) compare a shorter prefix of a hostile body of many different characters (ordinary
  pages are compared exactly as before), and recording findings no longer copies all the earlier ones for
  each new one. The crawler's resume checkpoint keeps at most 10,001 links per crawled page, in crawl order
  and without links it would never follow, and at most 4 million characters of links in all (a page past
  that is crawled but read again on a resume). The crawler does not follow a link or form URL longer
  than 8,192 characters (a server rejects it anyway), takes no links from a page whose `<base href>` is that
  long, and keeps at most 4 million characters of links per page; a page that exceeds one of these is
  reported as partly crawled. It analyses at most 100 forms, 2,000 form controls and 200,000 elements per
  page (reported as partly analysed, like a reached crawl limit), because a page of thousands of unclosed
  `<form>` or `<select>` tags made its form analysis quadratic and a long `<base href>` multiplied the
  length of every link. The Java stack-trace signature reads at most 1,000 characters before a frame and
  100 characters of a frame's file name; with an unbounded frame a 100 KB error page stalled a scan for
  over a minute.
- The dashboard's scan and profile forms no longer have an "Extra Nmap Flags" field; the scan technique and the ports
  are checked against fixed lists (see the Security notes), and the README no longer lists SCTP among the dashboard's
  scan techniques, which are the nine the forms offer.
- The Settings account form in the dashboard looks like the other forms: the username field is a dark input instead of a
  white box, the fields and the Update account button are spaced like the other Settings sections, the new and confirm
  password fields stack whenever the column is too narrow for both, and fields filled in by the browser keep the dark
  theme on the dashboard and on the sign-in page.
- Web scan log lines and coverage notes replace every query value of a URL with `REDACTED` and drop its userinfo
  and fragment (findings still redact credential-named parameters only, so that PoCs can be replayed), and the
  crawler logs a fixed message instead of the request exception. Text that a scanned host or a data provider
  controls is printed, saved and returned as one line without control, bidirectional or zero-width characters
  (a URL keeps them as percent-encoding, so a replay sends the request the scan sent). Query
  parameters that only contain "auth" or "pass" inside another word, such as `author`, `bypass` and
  `passenger`, are no longer redacted, so findings on them can be replayed as PoCs; credential names such as
  `auth`, `password`, `passwd`, `userpass`, `token` and `session` still are.
- A target host that cannot be IDNA-encoded (an empty or over-63-character label such as `example..test`)
  is reported as an unreachable web endpoint instead of aborting the scan, and web requests no longer fail
  with "filedescriptor out of range in select()" on Linux and macOS when more than 1,024 descriptors are
  open.
- The dashboard shows a vulnerability's severity as one of critical, high, medium, low or unknown (anything
  else is shown as unknown; the host badge and the severity filters follow the same mapping), and a missing
  severity no longer blanks the vulnerability table. A failed request while the dashboard loads no longer
  blanks the Settings forms: each section loads on its own, and the Save buttons for the NVD key, email and
  webhook stay disabled, with a notice, until the stored settings were read, so a later Save cannot replace
  the stored webhook URL, SMTP password or NVD key with empty values.
- Dashboard interaction: a double click on Start Scan starts one scan and the button keeps keyboard focus
  afterwards; live scan updates no longer rebuild the scan cards, so focus on Stop, Resume or Export
  survives and clicks on Stop are not lost; a faded toast no longer blocks clicks in the bottom-right
  corner; toasts are announced to screen readers through a polite live region; a start request answered
  with something other than JSON (for example an HTML 500 from a proxy) reports `Failed to start scan
  (HTTP <status>)` instead of "Cannot reach server". On windows narrower than 760 px the host detail panel
  is shown under the main area and selecting a host scrolls it into view. The Terminal tab keeps the
  reader's place when they scroll up, and its scan filter lists every scan, including scheduled ones. The
  dashboard polls scans and hosts every 1.5 s only while a scan is running, every 10 s otherwise and not at
  all in a hidden tab, and at once when the tab is shown again, a scan is started or a scheduled scan
  fires.
- Releasing: dispatching `publish-docker.yml`, `publish-pypi.yml` or the signature backfill by hand for a
  tag before v2.7.0 stops before anything is signed or published, with a message that names the missing
  build requirements file (only v2.7.0 and later can be dispatched). The PyPI workflow expects the PEP 440
  file names for a prerelease tag (`v2.8.0-rc.1` builds `2.8.0rc1`), and re-running the failed jobs of a
  release's `publish-pypi.yml` run skips files already on PyPI, so a partial upload can be completed (a run
  dispatched from `main` runs the gates and the build but cannot publish: the `pypi` environment admits
  only `v*` tags). `docs/RELEASING.md` lists the three signer identities (release run, recovery from
  `main`, authenticity backfill), `docs/SECURITY_TESTING.md` has a table of every workflow and describes
  the OWASP ZAP baseline scan and how to refresh its pinned image, and `GOVERNANCE.md` and `docs/SECRETS.md`
  record the identity and token handling of the Scorecard workflow.

### Security changes

- Stop writing the webhook URL, which is a credential, into logs and reports when a delivery fails
  (AUTOPWN-SA-2026-006, affects v2.6.0 and v2.6.1). The CLI console and saved reports, the dashboard log
  history (`/api/log`, `/api/events`) and the server log now carry only the exception class and HTTP
  status instead of the `requests` message that quotes the full URL. Rotate a webhook URL that has
  appeared in a log or report.
- Require `cryptography>=50.0.0` (it was `>=46.0.0`): earlier releases have known vulnerabilities,
  including the OpenSSL bundled in older wheels, and a plain `pip install` of the package or
  `requirements.txt` could keep an old copy. The locked version was already 50.0.2.
- Keep dashboard credentials and the CVE database out of the installed package directory, which is
  shared or read-only for a system installation and is discarded by single-file binaries. The
  per-user data directory is created readable only by its owner where the platform supports it.
- `install.sh` warns when a root daemon installed by an earlier release still runs its old copied
  source, which would otherwise keep running without the fixes in this release.
- `--daemon-install` refuses to create a root systemd service from an interpreter, package directory
  or `/opt/autopwn-suite` that an unprivileged user could modify (anything not owned by root, or
  writable by group or others, including every parent directory and symlink target). Without this a
  user-owned installation would let that user run code as root at the next service start.
- Install `install.sh` dependencies without a second copy of the application source under `/opt`,
  and keep `REQUIREMENTS_FILE=requirements-locked.txt` for hash-verified installs.
- Build the standalone binaries reproducibly. `scripts/build_binary.py` uses the CPython that
  `packaging/build-python.json` pins by SHA-256 (a self-contained python-build-standalone archive, so no
  library of the build machine is bundled), installs the hash-pinned dependencies (`requirements-locked.txt` and
  the universal, hash-pinned `packaging/requirements-build.txt`, with fixed wheel platform tags so the machine's
  glibc cannot change which build of a package is used) into a virtual environment of it and runs
  PyInstaller with `PYTHONHASHSEED=1` and the commit time as `SOURCE_DATE_EPOCH`. Pull requests and releases
  build every binary twice on its runner and fail unless both builds are byte-identical, so anyone can rebuild
  a binary from the release source and compare its SHA-256 with `SHA256SUMS`. Every binary is smoke-tested on
  the runner that built it and published only through the signed release workflow. The release manifest
  binds the binaries, `SHA256SUMS` and one CycloneDX SBOM per binary; `SHA256SUMS` also has its own
  Sigstore signature. Each SBOM is generated from that platform's build environment (installed
  packages, PyInstaller, CPython and its python-build-standalone release) rather than by scanning the
  executable. The binaries are not code-signed for Windows or macOS.
- Publish a signed SLSA v1 provenance attestation (`autopwn-suite-vVERSION.intoto.jsonl`) with each
  release; its subject is the release manifest, which binds every release file. It is self-attested by
  the release workflow, not produced by an isolated builder.
- Run ClusterFuzzLite (Atheris) fuzzing of the Nmap XML parser, the dashboard option schema and the
  account validation on pull requests that change the code (`fuzz/`, `.clusterfuzzlite/`).
- Publish the PyPI package through trusted publishing (no stored token) with PEP 740 attestations,
  after the same security and dynamic-analysis workflows as the container release. The wheel and
  source distribution are built twice from a pinned backend (`poetry-core==2.5.0`) and hash-pinned
  tools and are published only if both builds are byte-identical.
- Give the container build the release commit time as `SOURCE_DATE_EPOCH` (the validation job computed it but
  never exported it, so the build received an empty value), push the image only after the standalone binaries
  have been built so that a failed binary build leaves no unsigned image or moved `latest` tag, and extract the
  release source archive on Windows with a destination path that GNU tar can read. Pull requests now build the
  binaries from a `git archive` of the commit through the same source-archive handoff as the release.
- Install the policy's static-analysis tool (`bandit`) from a hash-pinned requirements file, and scan
  the pinned release build tools (PyInstaller, the wheel build tools and bandit) for known
  vulnerabilities in the security policy, and bundle `LICENSE`, `NOTICE` and the metadata of every
  packaged dependency in the standalone binaries.
- Bound the regular expressions that read target response bodies. A target controls every body and
  `re` holds the interpreter lock while it matches, so a hostile body (for example `/.env` with
  100,000 newlines, or a page repeating `microsoft odbc `) could freeze a scan, its Stop button and
  the whole dashboard for minutes. The checks now use bounded gaps and read a capped part of the
  body, and a test feeds 100 KB to 1 MB hostile bodies to each of them.
- A failed webhook delivery logs only the HTTP status and a failed dashboard email only the exception
  class: webhook response bodies (which can echo the secret URL path or carry terminal escape
  sequences) and SMTP error text no longer reach the console, the daemon log or the dashboard log.
- Four silent gaps in coverage or reporting are closed: a host that timed out reported as clean, stale cached NVD
  results in long-lived scans, root-level files skipped behind a redirecting front page, and notifications
  dropped after an NVD fallback. A hostile banner can no longer crash a scan through Rich markup.
- The loopback and Origin checks are unchanged; the Docker documentation now states that
  publishing to loopback keeps the port off the network but does not make a bridge-published port
  loopback for sign-in.
- AUTOPWN-SA-2026-007: The dashboard writes its settings, profiles and schedules files owner-only (mode 0600
  on POSIX) instead of with the process umask, which exposed the SMTP password, NVD key and webhook URL in
  the settings file to other local users (affects v2.6.0 and v2.6.1). When it starts it also restricts such
  a file that an earlier release left readable, removes the leftover temporary file of an interrupted save
  and logs one fixed line, so an upgraded installation needs no chmod; the copy it keeps of a profiles or
  schedules file it cannot load is created owner-only too.
- AUTOPWN-SA-2026-008: A failed test email or scan-notification email writes only the exception class, not
  the SMTP server's reply with its host and account names, to the dashboard process's log output and the
  dashboard log (affects v2.6.0 and v2.6.1).
- AUTOPWN-SA-2026-009: A sign-in with a lone-surrogate username is an ordinary failed sign-in (HTTP 401) that
  counts toward the throttle, instead of an uncounted HTTP 500 that let one client keep both hashing slots
  busy and block other sign-ins (affects v2.6.1), and a request body of deeply nested JSON is handled as
  malformed JSON instead of ending in HTTP 500 on every dashboard JSON route (affects v2.6.0 and v2.6.1).
- AUTOPWN-SA-2026-010: Stops `FLASK_DEBUG` from enabling Werkzeug's debugger and the unauthenticated
  `/console` in the dashboard.
- AUTOPWN-SA-2026-011: A hostile web target can no longer stall a scan, or the whole dashboard where a regular
  expression held the interpreter lock, with a crafted response body: the regular expressions over bodies
  (including the Java stack-trace signature), deeply nested HTML, difflib body comparisons, recording
  findings, the crawler's form analysis and very long links are bounded, and the crawl checkpoint no longer
  grows with the links or the pages crawled (affects v2.6.0 and v2.6.1). The HTML parser of the standard
  library is still slow on some inputs in older Python releases; run a current patch release.
- AUTOPWN-SA-2026-012: The dashboard now shows a vulnerability's severity only as critical, high, medium,
  low or unknown and escapes its CVSS score, because an attacker-chosen severity from a poisoned NVD answer
  or a copied vulnerability database could run script in the dashboard origin (affects v2.6.0 and v2.6.1).
- AUTOPWN-SA-2026-013: The daemon installer creates the configuration that the wizard writes
  (--create-config and --daemon-install) and its installed copy owner-only from their first byte, through a
  temporary 0600 file that replaces the final name in one step, so a local user polling the directory during
  a first --daemon-install can no longer read the SMTP password, NVD key or webhook URL (affects v2.6.0 and
  v2.6.1). An older readable copy is replaced instead of being written into, a symlink planted at the file
  name is not written through, and the install directory is created with mode 0755 (never wider; an umask of
  000 used to give 0777).
- AUTOPWN-SA-2026-014: The web dashboard no longer accepts Nmap options at all. The "Extra Nmap Flags" boxes
  are gone from the scan and profile forms, a scan, profile or schedule request with a non-empty nmap_flags
  is refused with HTTP 400, scan_technique must be one of the techniques the forms offer, and ports must be
  port numbers from 1 to 65535, ranges and comma lists, so the Nmap file options and the NSE options
  (--script, --script-args, --script-args-file) can no longer reach Nmap from the dashboard, and a target
  that starts with a dash is refused as well (affects v2.6.0 and v2.6.1). A profile or schedule that an
  earlier release saved with Nmap options is kept but never used: a copy of the file is set aside at
  startup, and a schedule that uses the profile is disabled with a log line that names the reason, either
  when it next comes due or when the profile is saved again. Saving the profile removes the options (even
  when the request does not mention nmap_flags) and turns off the enabled schedules that use it, because
  they would otherwise run without those options; enable each schedule again by hand. The command line
  (--nmap-flags) and the Python API (nmap_args) keep their trusted Nmap options.
- AUTOPWN-SA-2026-015: Do not follow redirects when posting the CLI webhook report or the dashboard webhook
  events: a 307 or 308 re-sent the report or event to the origin named in Location, and any redirect answer
  is now a failed delivery.
- AUTOPWN-SA-2026-016: Text that a scanned host or a data provider controls (web finding text, log lines and
  coverage notes, response headers kept with a finding, Nmap banners, hostnames, script output and failure
  messages, certificate names, NVD and local-database descriptions, Exploit-DB details and file names) is
  now one line without control, bidirectional or zero-width characters wherever it is printed, saved,
  returned or sent, so a hostile target can no longer forge a result line (a folded Location header used to)
  or drive the terminal, and the txt, svg and html reports, the webhook and email reports, the dashboard job
  log and the API results carry the same text. A URL that a host controls (a crawled link, a redirect)
  cannot lose those characters, because replay and the PoCs must send the same request: it keeps them as the
  percent-encoding that the HTTP client sends, in the finding, its recorded requests, observations and
  target and in the generated curl and Python PoCs (affects v2.6.0 and v2.6.1; fixed). NSE script output and
  the OS fingerprint keep their newlines, the zero-width joiner and non-joiner and the Mongolian vowel
  separator are removed from scanned text, and a lone surrogate in provider text no longer ends a scan with
  a UnicodeEncodeError.
- AUTOPWN-SA-2026-017: Web scan diagnostics now replace every query value of a URL with REDACTED whatever
  the parameter is called, and drop its userinfo and fragment, for any case of the scheme and for a target
  typed without a scheme; a target is redacted as one string, so an apostrophe, a quote, an angle bracket or
  a Unicode space inside a URL can no longer leave a later part of its query visible. This covers the line
  that announces a web scan, log lines, coverage notes, the target shown in dashboard job records, exports,
  history, webhook events and emails, the CLI parameter summary and generated report file names; the target
  the scan runs and resumes with is unchanged. The dashboard's server log, job log and job error now name
  the class of an unexpected exception instead of quoting its text (a failed scan shows "Unexpected error
  (<class>)"). Findings still redact only credential-named parameters so that proof-of-concept replays keep
  working, now with a longer list of credential names (code, key, sig, sid, otp, pw, pwd, ticket, nonce,
  bearer, cookie and others), so a secret in a parameter with another name, in a URL path or nested inside
  another parameter's value is still shown in a finding. A raw space in a link of a page is written as %20
  when the scan reads it (the request on the wire is the same), so it no longer ends the URL in a log line
  and leaves the rest of its query visible.
- AUTOPWN-SA-2026-018: Inflate the stored records of a copied vulnerability database within size limits and
  check their types, so a hostile or damaged mirror ends the lookup as incomplete instead of using unbounded
  memory or crashing the scan (affects v2.6.0 and v2.6.1; NaN and Infinity scores and lone-surrogate text
  are still accepted).
- AUTOPWN-SA-2026-019: Rich markup in a service banner, NVD record or Exploit-DB record no longer aborts a
  CLI or daemon scan run or fails a dashboard job, because that text is now printed as text and not parsed
  as markup (affects v2.6.0 and v2.6.1).
- AUTOPWN-SA-2026-020: The interactive confirmations and the Nmap install offer declined only on a bare "n",
  so "no", "nope" or a padded "n" still ran the refused step, including the exploit download and the sudo
  Nmap install; an unrecognized answer is now asked again instead of being taken as yes.
- AUTOPWN-SA-2026-021: The dashboard sign-in challenge is now a signed cookie that the server does not
  store, so a flood of requests to the sign-in page, from one address or many, can no longer evict the
  operator's pending sign-in or use memory (affects v2.6.1); the per-address cap of 16 and the limit of 128
  pending challenges are gone, and a restart of the dashboard or a change of the account ends the sign-in
  challenges that are open, so the page asks for a new one.

## [2.6.1] - 2026-10-16

### Functional changes

- **Breaking:** require sign-in for the web dashboard. A single administrator account is
  kept in `web_ui_auth.json` (username and scrypt password hash). A random `admin`
  password is generated and printed once on first launch; change it in Settings
  (Account, which needs the current password) or regenerate it with
  `--web-reset-account`, which also invalidates every session. Existing API clients
  and scripts must sign in (`/api/auth/login`) and send the session CSRF token on
  non-GET requests.
- **Breaking:** the dashboard now listens on `127.0.0.1` by default (previously
  `0.0.0.0`). The supplied `docker-compose.yml` sets `AUTOPWN_WEB_HOST=127.0.0.1`;
  the Docker image still sets `0.0.0.0` inside the container, so publish its port to
  loopback only (`-p 127.0.0.1:8080:8080`). Remote access needs an explicit
  `--web-host`/`AUTOPWN_WEB_HOST` and HTTPS: clients that are not loopback are
  refused over plain HTTP, or set `AUTOPWN_WEB_SECURE_COOKIE=1` behind a
  TLS-terminating reverse proxy.
- **Breaking:** web scan requests now verify target TLS certificates by default.
  Scans of targets with self-signed or otherwise untrusted certificates need the new
  `--insecure-tls` option (INI `insecure_tls`, or the dashboard's "Accept untrusted
  certificates" checkbox, web option `verify_tls`). The choice is recorded with each
  finding and honored by generated Python and curl PoCs and by replay.
- Read the NVD key, SMTP password and webhook URL from files named by
  `AUTOPWN_NIST_API_KEY_FILE`, `AUTOPWN_SMTP_PASSWORD_FILE` and
  `AUTOPWN_WEBHOOK_URL_FILE` (one line, at most 4096 bytes), at use time so
  rotation needs no restart. `api.txt` remains supported.
- Make the container build repeatable: the Dockerfile pins the base image digest and a
  Debian snapshot and installs hash-pinned `requirements-locked.txt` (generated from
  `poetry.lock` by `scripts/export_locked_requirements.py`), and honors
  `SOURCE_DATE_EPOCH`. `install.sh` and `uninstall.sh` honor `PREFIX`, `BINDIR`,
  `APPDIR` and `DESTDIR` for packagers; defaults are unchanged.
- Add a pinned Python lint gate (Ruff rules E, W, F, B, I at 200 columns), ESLint and
  JavaScript syntax checks and the locked-requirements check to the required Poetry
  CI job; project-originated Deprecation, Future and Syntax warnings are errors
  under pytest. See [coding standards](docs/CODING_STANDARDS.md), with local commands
  and Passing badge evidence documented.
- Consolidate release notes, SBOMs and security reports into one verified ZIP,
  keeping new release publications to five files including source and signatures.
- Refresh the original independent-human approval checks after review changes,
  avoiding duplicate approval checks and stale failures after approval.
- Document project governance, dependency selection, source builds, architecture,
  all external interfaces, release operations and security-assessment results.
- Add documents for the [roadmap](docs/ROADMAP.md), [continuity](docs/CONTINUITY.md),
  [accessibility](docs/ACCESSIBILITY.md), [internationalization](docs/INTERNATIONALIZATION.md),
  [coding standards](docs/CODING_STANDARDS.md), the assurance case
  (`docs/ASSURANCE_CASE.md`) and the [regression-test ledger](docs/REGRESSION_LEDGER.md).
- Add an SPDX license identifier and copyright notice to every source file.
- Add an OWASP ZAP baseline scan of the running dashboard (unauthenticated and authenticated passes) that
  runs on pull requests and gates image publication, plus seeded fuzz tests for the parsers, validators
  and login endpoints. The first ZAP run found missing security headers, now fixed.
- Limit the blocking vulnerability gate to Python requirements. Operating-system packages in
  the base image are still inventoried and reported but no longer block a release; known
  malicious packages still block in any ecosystem.
- Prepare official source archives from reviewed version tags and publish
  descriptive version notes alongside a signed release manifest.

### Security changes

- Fix profile metadata HTML injection, enforce certificate/hostname validation
  for SMTP TLS, suppress ambient credentials in all diagnostic web requests,
  and interrupt slow HTTP/HTTPS responses on deadline or scan Stop. Evidence
  replay uses the same bounded transport, including standalone downloads.
  These fixes address AUTOPWN-SA-2026-002 through 005; dashboard access is covered by
  the next entries.
- Fix AUTOPWN-SA-2026-001 (unauthenticated dashboard administration) with
  a loopback default bind, sign-in on every route by default,
  scrypt password hashing, server-side revocable 8-hour sessions in an `HttpOnly`,
  `SameSite=Strict` cookie, per-session CSRF tokens on non-GET requests, same-origin
  `Origin` checks (CORS is no longer enabled), failed-login rate limiting with
  bounded hashing capacity, HTTPS required for non-loopback clients, and no-store,
  nosniff, frame-deny, Content-Security-Policy (strict on the sign-in page; same-origin with
  inline code still allowed on the dashboard), Permissions-Policy and cross-origin isolation
  response headers, with the server version no longer disclosed. Residual limits are one shared administrator account, no MFA,
  plaintext-at-rest settings and operator-provided HTTPS for remote access.
  The maintainer decided on 2026-10-16 that this closes the advisory; v2.6.0 and
  earlier remain affected.
- Verify target certificates by default for core, crawl, directory, probe and
  evidence-replay web requests, which previously accepted any certificate. TLS
  diagnostics still inspect untrusted certificates and legacy protocols without
  trusting them and send no HTTP request or credentials.
- Credential files keep NVD, SMTP and webhook secrets out of the dashboard's
  `web_ui_settings.json`, which otherwise stores them in plaintext.
- Add a reviewed authenticity-backfill workflow that signs original release
  bytes and publishes current SBOMs/findings without rebuilding or replacing
  images; new-release and rebuild security gates remain mandatory.
- Add keyless Cosign signing and verification for release manifests and exact
  container digests, using restricted release-job permissions and pinned actions.
- Define coordinated disclosure response targets and a predictable public
  vulnerability-information channel.
- Require CI results through repository branch settings; these settings must be
  verified separately from the documentation/workflow change.
- Add fail-closed OSV/Bandit policy checks, version-specific VEX handling,
  dependency license review, and independent human approval enforcement.
- Build and inspect each container architecture before publication, attach
  CycloneDX SBOMs, and bind SBOM/VEX hashes into the signed release manifest.
- Publish a threat model, credential access/rotation policy, support lifecycle
  and end-of-life rules. Separate build, registry, signing and upload privileges.
- The assessment identifies existing runtime issues. The infrastructure changes do
  not themselves fix them; local fixes and mitigations (none released) are listed
  above. See the assessment and advisory status.

## [2.6.0] - 2026-10-15

### Functional changes

- Add a dedicated web-security dashboard, website-only scans, selectable checks,
  evidence details, PoC downloads, explicit verification and report exports.
- Resume incomplete/stopped scans while retaining completed checks, findings,
  discovery and successful CVE work. Save independent web pacing and coverage
  controls in profiles and schedules.
- Replace the Python Nmap wrapper with the native XML/subprocess adapter shared
  by CLI, Python API and dashboard, including progress, cancellation and cleanup.
- Preserve timed-out hosts and failed crawl pages as incomplete so Resume can
  retry them; retain redirect evidence and replay the final scoped URLs.

### Security changes

- Replay uses stored same-origin evidence plans, rejects missing redacted input,
  limits concurrency and remains disabled in offline mode.
- Resume returns stable public validation errors rather than raw exceptions;
  findings capture diagnostic metadata with sensitive URL fields redacted.
- Document intentional legacy-TLS diagnostic handshakes and distinguish
  candidate findings from confirmed exploit impact.
- Existing risks discovered after release are listed in the security advisory
  index; this release must not be described as free of known vulnerabilities.

[Merged changes and validation](https://github.com/GamehunterKaan/AutoPWN-Suite/pull/81).

## [2.5.0] - 2026-10-09

### Functional changes

- Add an explicit portable NVD database download, status, offline lookup and
  database export/transfer workflow.
- Add live scan progress and cancellation through the dashboard and Nmap adapter.

### Security changes

- Explicit offline mode disables internet integrations while retaining requested
  target scans, and prevents automatic dependency/database downloads.
- Validate NVD feed records, decompressed hashes/sizes and readiness before
  atomically replacing the usable local database.

[Merged changes](https://github.com/GamehunterKaan/AutoPWN-Suite/pull/79).
