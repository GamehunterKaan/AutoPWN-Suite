# AutoPWN Suite threat model and attack surface

Assessed 2026-10-15. Runtime scope is v2.6.0; the model also covers the
Baseline 2/3 CI and release automation proposed on `security/openssf-baseline-2`,
which shipped in v2.6.1.
An independent, fresh-context source review mapped runtime resources; the parent
verified material consumers and reconciled the subsequently separated release
jobs. This is static architecture analysis, not a penetration test or a new
repository security audit. The five validated runtime findings remain attributed
to [the assessment](SECURITY_ASSESSMENT.md), not newly discovered here.
The 2026-10-16 update adds a metadata-only authenticity-backfill path for already
published releases, with existing-image findings preserved in signed reports.
Since 2.10.0 the non-author approval is enforced by branch protection alone; the
approval-check workflows and their review-event refresh handler were removed.
New publication staging bundles supporting reports and notes into one ZIP;
the signed manifest binds the ZIP and each member hash while source downloads
remain separate. Existing published releases are not repackaged by this change.
Passing preparation, shipped in v2.6.1, adds a pinned correctness-lint profile and frontend
syntax checks to the existing read-only test job. Warning cleanup preserves
public re-exports and shared fixtures. A separate remediation update
fixes findings 002-005: escaped profile metadata, authenticated SMTP TLS,
anonymous diagnostic HTTP and deadline/cancellation-aware transport shared
with standalone replay. These fixes shipped in v2.6.1, not in v2.6.0.
Further changes, also shipped in v2.6.1, add dashboard sign-in (one administrator
account, server-side revocable sessions, CSRF and same-origin checks, HTTPS
required for non-loopback clients), a loopback default dashboard bind, default
certificate verification for web scan requests (`--insecure-tls` opts out),
`*_FILE` credential files, a hash-pinned repeatable container build and
relocatable installer staging. Finding 001 is therefore **fixed in v2.6.1**;
the maintainer decided on 2026-10-16 that the dashboard authentication closes
the advisory, and the residual limits are a single
shared account, no MFA, plaintext-at-rest settings and operator-supplied HTTPS
for remote access. Source references below name functions where line numbers
move frequently.

## 1. Overview

AutoPWN Suite is a trusted-operator security scanner. CLI, Python callers and the
dashboard select targets/options, run native Nmap, query online NVD or a local
mirror, optionally probe web services and produce observations/exports.
Dashboard settings, profiles and schedules persist; scan jobs/checkpoints remain
in process memory. There is no multi-tenant identity or object-ownership model:
since v2.6.1 the dashboard has one shared administrator account, and
whoever holds it controls every scan, profile, schedule and setting.

| Component | Entry point or consumer |
| --- | --- |
| CLI and configuration | `autopwn_suite/cli.py` `StartScanning` and `main`, `autopwn_suite/utils.py` `cli` and `InitArgsConf` |
| Synchronous library | `autopwn_suite/api.py:100`, `autopwn_suite/api.py:172` |
| Dashboard, scheduler, browser | `autopwn_suite/web_ui.py` `_scheduler_loop` and `_build_app`, `autopwn_suite/web_auth.py` `install_auth`, `autopwn_suite/web_ui_static/app.js` `initDashboard` and `connectSSE` |
| Native scanning and XML | `autopwn_suite/nmap_backend.py:159`, `autopwn_suite/nmap_progress.py:98` |
| Web probes and recorded-evidence replay | `autopwn_suite/web/http.py` `bounded_request`, `autopwn_suite/web/poc_runtime.py` `verify_plan` |
| Providers and database | `autopwn_suite/nist_search.py:138`, `autopwn_suite/vulnerability_db.py:61` |
| Self-update | `autopwn_suite/update_checker.py` `check_for_updates`, `apply_update`, `verify_release_source`, `install_method` and `apply_package_update`, `autopwn_suite/cli.py` `main`, `autopwn_suite/web_ui.py` `api_app_update_check` and `api_app_update_apply`, `autopwn_suite/web_ui_static/app.js` `maybeCheckForUpdates` |
| Notifications, credential files and downloads | `autopwn_suite/report.py:37`, `autopwn_suite/credential_files.py` `read_credential_file`, `autopwn_suite/getexploits.py:135` |
| Installed/service/container startup | `install.sh` (daemon check, command link step), `autopwn_suite/daemon/daemon_installer.py` (`_root_controlled`, `CopyFiles`, `UninstallDaemon`), `Dockerfile` (`ENV`/`ENTRYPOINT`), `docker-compose.yml:6` |
| CI and release | `.github/workflows/security.yml:20`, `.github/workflows/publish-docker.yml:24`, `scripts/release_assets.py:97` |
| Existing-release authenticity backfill | `.github/workflows/backfill-release-signatures.yml:27`, `scripts/release_assets.py:23`, `scripts/release_assets.py:60` |

### Self-update verification

`--apply-update` verifies the release manifest with Sigstore before it moves the
checkout: the identity must be `publish-docker.yml` in this repository with the
GitHub Actions OIDC issuer, and the manifest's `release` and `source_commit`
must both match what the updater is about to apply.

That defends against a tag that was moved, re-pointed or re-created after the
release was signed, and against a manifest taken from a different release or a
different repository.

The verifier is the optional `sigstore` package (the `update` extra); a checkout
without it refuses the update (`update_extra_missing`) rather than skip the check.
Its trust root comes from Sigstore's TUF repository (`tuf-repo-cdn.sigstore.dev`),
which `sigstore` refreshes before verifying and caches under the account's
`sigstore-python` user data and cache directories; a trust root that cannot be
loaded is a refusal (`update_trust_root_unavailable`).

It does not defend against anyone who can run the release workflow: they can
sign a manifest for a tag they control, so the signing authority is only as
strong as write access to this repository. It also says nothing about the
contents of the published artifacts beyond the commit they were built from.


```mermaid
flowchart LR
  O[Trusted operator / Python caller] --> C[CLI / library]
  B[Administrative browser] --> I[Loopback, or HTTPS plus operator network controls]
  I --> L[Sign-in, session and CSRF checks]
  L --> W[Dashboard / scheduler]
  C --> N[Native Nmap process]
  W --> N
  C --> H[HTTP probes / replay]
  W --> H
  N <--> T[Untrusted selected targets]
  H <--> T
  C <--> V[NVD / local CVE mirror]
  C <--> UP[GitHub update source]
  W <--> UP
  W <--> V
  W <--> D[Settings / profiles / schedules]
  C --> R[Reports / notifications]
  W --> R
  P[Contributor PR] --> Q[Read-only tests / SCA / SAST]
  Q --> U[Independent human review: branch protection]
  U --> M[Protected main / release tag]
  M --> A[Read-only build / SBOM / image SCA]
  A --> X[Registry push]
  X --> S[OIDC signing]
  S --> G[GitHub asset upload]
  M --> AB[Existing release: pinned original image digest]
  AB --> AI[Read-only inventories / visible SCA findings]
  AI --> AS[Sign original digest and assessment metadata]
  AS --> G
```

Since v2.6.1 the dashboard authenticates its own clients
(`autopwn_suite/web_auth.py`): every route is private by default through one
`before_request` handler, except the login page and its assets and the sign-in
endpoint. Sessions are server-side, revocable and last 8 hours; the cookie is
`HttpOnly` and `SameSite=Strict`, non-GET requests need a per-session CSRF token,
and a mismatched `Origin` is rejected. A `Host` name that is neither `localhost`, the `--web-host` name nor listed in
`AUTOPWN_WEB_ALLOWED_HOSTS` is refused before anything else, against DNS rebinding; IP addresses pass, and a
proxy setup (`AUTOPWN_WEB_SECURE_COOKIE=1`) without a list accepts every name. Clients that are not loopback must use
HTTPS (or the operator sets `AUTOPWN_WEB_SECURE_COOKIE=1` behind a
TLS-terminating proxy); providing that HTTPS and network restriction remains an
operator obligation. A request relayed by a reverse proxy on the same host
arrives from a loopback address and is treated as local, and failed-login
throttling is keyed by that peer address, so restrict such a proxy's backend and
exposure. A sign-in challenge is a signed cookie (HMAC-SHA256 with a random key that
exists only in the running process, over an expiry, the CSRF token and the account
revision) and the server stores nothing for it, so a flood of challenge requests cannot
evict another client's pending sign-in or use memory, whatever the peer addresses or
proxy; it costs only the work of answering. The challenge carries no authority, so it
is not single-use: replaying one only permits another sign-in attempt, which the
throttle counts. A restart or an account change ends the open challenges. The
throttle still lets any client that can reach the sign-in delay a sign-in by failing it
(five failures per address and 30 in all within a minute), so rate-limit sign-in
requests at the proxy. v2.6.0 has none of this. GitHub protection and provider credentials are
independently enforced external controls; a diagram does not establish their live
configuration.

### Effective resources and startup differences

In the table, `ROOT` means the checkout directory; `<user data dir>` is the per-user data directory; `CWD` is the invoking process's
working directory. Each listed JSON path is an ordinary unencrypted file.
`AUTOPWN_DATA_DIR` overrides the per-user data directory (`~/.local/share/autopwn-suite`,
`%LOCALAPPDATA%\autopwn-suite` or `~/Library/Application Support/autopwn-suite`) for dashboard JSON (including
the administrator account file) and the default CVE database only. Use an
absolute path: dashboard resolution does not expand a leading tilde
(`data_dir` in `autopwn_suite/paths.py`, `_DATA_DIR` in `autopwn_suite/web_ui.py`, `database_path` in
`autopwn_suite/vulnerability_db.py`). Installed paths below are the defaults;
`APPDIR`/`PREFIX` relocate the installed application directory.

| Deployment or workflow | Resource or capability | Configuration and precedence | Safe effective value/location | Readers/writers or recipients | Enforcing control / evidence |
| --- | --- | --- | --- | --- | --- |
| Source dashboard | Integration secrets/settings | Data-dir env > per-user default | `<user data dir>/web_ui_settings.json` | Process, host-authorized readers/backups, signed-in settings API clients | Host ACL; written with mode `0600` on POSIX regardless of the umask or the data directory's mode, atomic replacement, no encryption; a settings, profiles, schedules or account file that an earlier release left readable by group or others is restricted to `0600` when the dashboard starts, without following symlinks and without failing startup when it cannot, and the old temporary file of an interrupted save is removed (`_tighten_data_files`); values supplied by `*_FILE` credential files are never written here; `_SETTINGS_FILE`, `_write_json`, `_tighten_data_files`, `api_settings_get` and `api_settings_put` in `autopwn_suite/web_ui.py` |
| Dashboard (all deployments) | Administrator account | Same data-dir chain as settings | `web_ui_auth.json` beside the settings file: plaintext username, scrypt hash (N=32768, r=8, p=3, 16-byte random salt) and revision; lock file `web_ui_auth.json.lock` | Process, host-authorized readers/backups | Atomic replacement; temporary file created with mode 0600; strict load validation; `AccountStore` in `autopwn_suite/web_auth.py`. Random `admin` password printed once at first launch; `--web-reset-account` regenerates it |
| CLI and dashboard | NVD key, SMTP password, webhook URL and (dashboard) webhook signing secret files | `AUTOPWN_NIST_API_KEY_FILE`, `AUTOPWN_SMTP_PASSWORD_FILE`, `AUTOPWN_WEBHOOK_URL_FILE`, `AUTOPWN_WEBHOOK_SECRET_FILE`, and the INI options `apikey_file`, `email_password_file` and `webhook_file`, name one-line files of at most 4096 bytes UTF-8; explicit CLI value first, then INI value or INI `*_file` (read once at start and skipped when its CLI flag was typed), then `*_FILE` environment variable, then prompt or `api.txt`; dashboard `*_FILE` values override stored settings | Operator-chosen secret path (for example a mounted secret) | Scanner/dashboard process (including the root daemon when configured in its INI file) reading at start (INI) or use time (env/dashboard, rotation without restart) | Host/secret-mount permissions; unreadable or malformed files are reported without printing content; `autopwn_suite/credential_files.py`, `_get_setting` in `autopwn_suite/web_ui.py`, `InitArgsConf`, `InitArgsAPI` and `InitReport` in `autopwn_suite/utils.py` |
| Source dashboard | Profiles | Same data-dir chain | `<user data dir>/web_ui_profiles.json` | API clients, scheduler, host readers | Validation/locks and host permissions; a profile that an earlier release saved with Nmap options (or a technique or ports outside the structured fields) is kept, a copy of the file is set aside at startup, and the scheduler disables the schedules that use it instead of scanning; saving the profile again replaces the stored options and disables the enabled schedules that use it, so none runs without them until it is enabled by hand; `_PROFILES_FILE`, `_refused_profiles` in `autopwn_suite/web_ui.py` |
| Source dashboard | Schedules | Same data-dir chain | `<user data dir>/web_ui_schedules.json` | API clients, scheduler, host readers | Validation/locked launch; a schedule record that carries Nmap options is refused like a request; `_SCHEDULES_FILE` in `autopwn_suite/web_ui.py`, `_scheduler_loop` |
| Installed command dashboard | Settings | Env > per-user default | `<user data dir>/web_ui_settings.json` | Invoking account, host readers, API clients | The command link preserves identity/CWD; `install.sh` (`APPDIR`, link step), `_SETTINGS_FILE` in `autopwn_suite/web_ui.py` |
| Installed command dashboard | Profiles | Same data-dir chain | `<user data dir>/web_ui_profiles.json` | Process/API/scheduler | Host permissions/profile validation; `install.sh` (`APPDIR`), `_PROFILES_FILE` in `autopwn_suite/web_ui.py` |
| Installed command dashboard | Schedules | Same data-dir chain | `<user data dir>/web_ui_schedules.json` | Process/API/scheduler | Host permissions/scheduler validation; `install.sh` (`APPDIR`), `_SCHEDULES_FILE` in `autopwn_suite/web_ui.py` |
| Plain Docker | Settings | No data-dir env in image | `~/.local/share/autopwn-suite/web_ui_settings.json` in the container | Container process, API, host-authorized storage readers | Runtime filesystem controls; `Dockerfile` (`WORKDIR /app`, no `AUTOPWN_DATA_DIR`), `_SETTINGS_FILE` in `autopwn_suite/web_ui.py` |
| Plain Docker | Profiles | Per-user default | `~/.local/share/autopwn-suite/web_ui_profiles.json` in the container | Process/API/scheduler | Runtime permissions; `Dockerfile` (`WORKDIR /app`), `_PROFILES_FILE` in `autopwn_suite/web_ui.py` |
| Plain Docker | Schedules | Per-user default | `~/.local/share/autopwn-suite/web_ui_schedules.json` in the container | Process/API/scheduler | Runtime permissions; `Dockerfile` (`WORKDIR /app`), `_SCHEDULES_FILE` in `autopwn_suite/web_ui.py` |
| Supplied Compose | Settings | Explicit data-dir env + named volume | `/data/web_ui_settings.json` | Process/API, volume readers/backups | Volume/host permissions, no encryption; `docker-compose.yml:6`, `_SETTINGS_FILE` in `autopwn_suite/web_ui.py` |
| Supplied Compose | Profiles | Same Compose mapping | `/data/web_ui_profiles.json` | Process/API/scheduler/volume readers | Profile validation; `docker-compose.yml:9`, `_PROFILES_FILE` in `autopwn_suite/web_ui.py` |
| Supplied Compose | Schedules | Same Compose mapping | `/data/web_ui_schedules.json` | Process/API/scheduler/volume readers | Schedule validation; `docker-compose.yml:9`, `_SCHEDULES_FILE` in `autopwn_suite/web_ui.py` |
| Every dashboard deployment | Set-aside copies of unreadable files | Written when the settings file cannot be loaded (since the release after 2.9.1; the file then stays in place) or holds an unknown key or a wrong-typed `nist_api_key`, `language` or notification field (the file loads without them, each known field taking its default, and stays in place), or when a profiles or schedules file cannot be loaded, holds invalid entries, or holds a profile or schedule that this release refuses (Nmap options saved by an earlier release, or a technique or ports outside the structured lists; the file then stays in place with all its entries) | `web_ui_settings.json.corrupt-<UTC timestamp>`, `web_ui_profiles.json.corrupt-<UTC timestamp>` and `web_ui_schedules.json.corrupt-<UTC timestamp>` beside the original (one copy of an identical file) | Host readers, backups | A settings copy holds the NVD key, SMTP password and webhook URL that the original stored. A copy is created owner-only (mode `0600` on POSIX), whatever the original's mode; a file moved aside instead keeps the mode it had, which the dashboard has already restricted to `0600` when it started unless it could not change that file (`_tighten_data_files`). The copy is never read back, so it holds whatever the original held; the dashboard does not delete it, so remove it when it is no longer needed; `_set_aside` in `autopwn_suite/web_ui.py` |
| Source CLI/library/dashboard | CVE mirror | Explicit database > data-dir env > per-user default | `<user data dir>/vulnerabilities.sqlite3` | Read-only scan snapshots, explicit updater, dashboard download clients | Read-only transaction/staged replacement; `autopwn_suite/vulnerability_db.py:61`, `autopwn_suite/vulnerability_db.py:140`, `api_download_vulnerability_database` |
| Installed command/daemon | CVE mirror | Same explicit/env/default chain | `<user data dir>/vulnerabilities.sqlite3` | Invoking account or root daemon, updater | Host permissions + DB controls; `install.sh` (`APPDIR`), `autopwn_suite/daemon/daemon_installer.py:387`, `autopwn_suite/vulnerability_db.py:61` |
| Plain Docker | CVE mirror | Explicit path > runtime env > per-user default | `~/.local/share/autopwn-suite/vulnerabilities.sqlite3` in the container | Container scanner/updater/API download | Runtime permissions + DB controls; `Dockerfile` (`WORKDIR /app`), `autopwn_suite/vulnerability_db.py:61` |
| Supplied Compose | CVE mirror | Explicit path > `AUTOPWN_DATA_DIR=/data` | `/data/vulnerabilities.sqlite3` | Scanner/updater/API, volume readers | Volume permissions + DB controls; `docker-compose.yml:6`, `autopwn_suite/vulnerability_db.py:61` |
| Explicit DB updates | Lock/staging/feed files | Derived from resolved DB parent | `<database>.update-lock`, sibling `.nvd-*.sqlite3`, temporary feed files | Updater and authorized file readers | Exclusive update transaction, hash/size validation, fsync/replace/cleanup (the next update also removes the staging files and their SQLite journals, named after a digest of the database file name, that a killed update left behind); `autopwn_suite/vulnerability_db.py:362` (lock), `autopwn_suite/vulnerability_db.py:318` (feed download and verification), `autopwn_suite/vulnerability_db.py:440` (replace) |
| CLI or signed-in dashboard, any installation | Update channel | Explicit `--update-channel` or dashboard channel > saved value > `release` | `<user data dir>/update_channel.txt`: one word, `release` or `commit`; any other content is ignored | Invoking account | Host permissions; a missing data directory is created with mode `0700` on POSIX; `resolve_update_channel` in `autopwn_suite/update_checker.py` |
| CLI, any installation | Interface language | Explicit `--lang` > `AUTOPWN_LANG` > saved value > system locale > `en` | `<user data dir>/language.txt`: `en` or `tr`; any other content is ignored | Invoking account | Host permissions; a missing data directory is created with mode `0700` on POSIX; `resolve_language` in `autopwn_suite/i18n.py` |
| Dashboard | Interface language | Browser `localStorage` (`apwn_lang`) > browser language > `en`; the output of a scan is returned in the language of the `X-App-Language` header, or of `lang` for the event stream > as it was logged; notification texts use the `language` key of the settings > the language of the request that started the scan or saved its schedule > the server's language | Browser storage (`apwn_lang_changed` in `sessionStorage` marks a change until the page has loaded again), `language` in `web_ui_settings.json` and in each schedule | The signed-in browser; signed-in settings API | Values, the `X-App-Language` header and `lang` included, are checked against the `en`/`tr` allowlist before use and only choose between the installed catalogs; the values in a line of the output are cleaned before it is stored, so every translation of it holds the cleaned ones; `detectLang` in `autopwn_suite/web_ui_static/i18n.js`, `use`, `in_language` and `cleaned` in `autopwn_suite/i18n.py`, `_notification_gettext` in `autopwn_suite/web_ui.py` |
| Dashboard | Keyboard shortcuts on or off | Browser `localStorage` (`autopwn-shortcuts`) > on | Browser storage only; never sent to the server | The signed-in browser | Only the value `off` has an effect; `setShortcuts` in `autopwn_suite/web_ui_static/app.js` |
| Source/native CLI | NVD key | CLI key > INI `apikey` or `apikey_file` > `AUTOPWN_NIST_API_KEY_FILE` file > CWD `api.txt`; offline skips | Credential reference only, optional key file, optional `CWD/api.txt` | Scanner/NVD API header | Host permissions + provider HTTPS; `InitArgsConf` and `InitArgsAPI` in `autopwn_suite/utils.py`, `autopwn_suite/credential_files.py`, `autopwn_suite/nist_search.py:198` |
| Library | Key and export | Explicit caller arguments | In-memory key; default `CWD/autopwn.json` | Calling app, NVD, file readers | Caller authority; no dashboard settings load; `autopwn_suite/api.py:100`, `autopwn_suite/api.py:172` |
| Dashboard | NVD key | Per-job key > `AUTOPWN_NIST_API_KEY_FILE` file > persisted NVD key | Secret reference in deployment-specific settings, or the key file | NVD; signed-in administrative settings API (stored values only; file values are not returned) | Sign-in/ACL; job serialization removes key; `ScanJob.to_dict`, `_run_scan` and `api_settings_get` in `autopwn_suite/web_ui.py` |
| CLI through source/installed command | Reports | Explicit output > output folder > CWD default | `CWD/outputs/YYYY-MM-DD_<target>.<format>`, with a scan interval `YYYY-MM-DD_HH-MM-SS_<target>.<format>` | Operator/file readers | Account permissions, filename sanitization (a URL target is redacted as one string first, `redact_target`); the `json` report is the redacted dashboard scan record without credentials (`CliScanJob` in `autopwn_suite/json_report.py`); the `sarif` report is made from that record only (`autopwn_suite/sarif_report.py`), percent-encodes host and URL path in its relative artifact URIs, and breaks the Markdown-style links that scanned or CVE text could place in a message; it is never uploaded by the application, and an operator who uploads it shares hosts and findings with every reader of those alerts; `SaveOutput` in `autopwn_suite/utils.py` |
| Docker CLI | Reports | Same CWD rules | `/app/outputs/...` by default, outside Compose data volume | Operator/container-storage readers | Runtime permissions; `Dockerfile` (`WORKDIR /app`), `SaveOutput` in `autopwn_suite/utils.py` |
| Root daemon | INI/report/log | Generated config (may name credential files via `apikey_file`, `email_password_file` and `webhook_file`); unit sets account and CWD | `/opt/autopwn-suite/autopwn-daemon.conf`, `/opt/autopwn-suite/outputs/...`, `/var/log/autopwn-daemon.log` | Root process, host readers, configured receivers | Unit explicitly runs root, so the installer refuses unless the interpreter or binary, the package directory and `/opt/autopwn-suite` and all their parents are root-owned and not group/world-writable (`_root_controlled`; a pipx or user-owned venv is rejected) and that interpreter can import the package from `/opt/autopwn-suite`, as the unit does (`_service_can_import_package`; a source checkout run as `python autopwn.py` is rejected), both checked before the wizard asks anything (`_check_installable`), so a refusal leaves no secret-bearing configuration behind; `install.sh` run as a normal user stops when the installed unit names its application directory or cannot be read, so an upgrade does not hand the service's files to that user (AUTOPWN-SA-2026-027), and `uninstall.sh` removes the configuration together with the unit; the log holds the scan output (hosts, ports, CVEs) and is created with mode 0600, and each install sets an existing log to 0600 (releases through 2.9.2 created it with mode 0664); install directory created with mode 0755 (never wider, because the umask can only remove bits; an existing directory keeps its mode); the configuration, because it can hold the SMTP password, NVD key or webhook URL (or paths to credential files via `apikey_file`, `email_password_file` and `webhook_file`, which the daemon reads as root at start and which must stay root-owned and mode 0600), is created owner-only from its first byte, both the wizard's file (`_write_config`) and the copy in `/opt/autopwn-suite` (`_install_config`): `_private_file` writes a new temporary file beside it (`O_EXCL`, mode 0600) and replaces the final name in one step, so no readable copy exists while it is written, a copy that was readable is replaced rather than written into, and a failure leaves no temporary file (Linux; Windows has no POSIX modes); `_install_config` reads the wizard's file back from the working directory without following a symlink and installs it only when it is a regular file of the installing user, so a file another account put there under that name is refused; `autopwn_suite/daemon/daemon_installer.py:381`, `autopwn_suite/daemon/daemon_installer.py:394`, `autopwn_suite/daemon/daemon_installer.py:401` |
| Explicit exploit download | Reference bytes | CWD + sanitized product/CVE/filename | `CWD/exploits/<product>/<CVE>/<filename>`; daemon CWD `/opt/autopwn-suite`, Docker CWD `/app` | Operator/file readers | Numeric provider IDs/path sanitization; no execution step; `autopwn_suite/getexploits.py:59`, `autopwn_suite/getexploits.py:131` |
| CLI notifications | Temporary report | OS temp selection + random directory | `<OS-temp>/autopwn-report-*/report.html` or `report.log` | Process, SMTP/webhook receiver | TemporaryDirectory cleanup, OS permissions; `autopwn_suite/report.py:48`, `autopwn_suite/report.py:107` |
| Dashboard | Jobs/evidence/logs/exports | Process registries and attachment responses | Memory; 5000 log entries, 100 completed scans (a completed scan drops its Nmap resume data); no persistent job recovery | Administrative API/SSE clients | Locks, bounded histories, event-stream resume ids (`Last-Event-ID`, `after`) accepted only as 1 to 18 ASCII digits, redaction (every query value, userinfo and fragment of the target a job record, export or notification shows, redacted as one string with `redact_target`, and of the URLs in web log lines and coverage notes, `redact_text`; credential-named query values in findings, `redact_url`), fixed text and the exception class instead of exception text in the job log, the job error and the server log of the web and network-scan paths, vulnerability lookups, the scheduler and database updates, sign-in and network controls; `ScanJob`, `_MAX_LOG_HISTORY`, `_MAX_COMPLETED_SCANS`, `_resume_point` and `api_scan_download` in `autopwn_suite/web_ui.py` |
| Native scanning | Nmap executable and temporary output | Adapter path or PATH; process identity | argv process; 1 MiB spool thresholds then OS temp | Nmap, selected targets, XML parser | Target/option checks, shell=False, process cleanup; `autopwn_suite/nmap_backend.py:160`, `autopwn_suite/nmap_progress.py:98`, `autopwn_suite/nmap_progress.py:124`, `autopwn_suite/nmap_progress.py:172` |
| Source CLI/dashboard | Listener | CLI flags > INI WEBUI > environment defaults | `127.0.0.1:8080` absent overrides (v2.6.0 defaulted to `0.0.0.0`) | Clients that can reach the chosen interface; non-loopback peers also need HTTPS | Loopback default bind, sign-in, HTTPS requirement for remote peers; `--web-host` in `cli` and `InitArgsConf` (`WEBUI` section) in `autopwn_suite/utils.py`, `start_server` in `autopwn_suite/web_ui.py` |
| Direct library server call | Listener | Function arguments/defaults, no independent env lookup | `127.0.0.1:8080` absent arguments | Caller-deployment clients | Caller bind/ingress; sign-in applies to the application built by `start_server` |
| Plain Docker | Listener | Image `ENV AUTOPWN_WEB_HOST=0.0.0.0` unless overridden | `0.0.0.0:8080` inside the container; reachable wherever the port is published | Clients that reach the published port; non-loopback peers need HTTPS, and a bridge-published port reaches the dashboard from the bridge gateway, which is non-loopback, so every client needs HTTPS | `-p 127.0.0.1:8080:8080` keeps the port off the network but does not make sign-in work over plain HTTP: use host networking with `AUTOPWN_WEB_HOST=127.0.0.1` (the Compose row), or a TLS proxy that keeps `Host` with `AUTOPWN_WEB_SECURE_COOKIE=1`; `Dockerfile` (`AUTOPWN_WEB_HOST` comment and `ENV`), `authenticate_request` in `autopwn_suite/web_auth.py` |
| Supplied Compose | Listener | Compose env `AUTOPWN_WEB_HOST=127.0.0.1`; later CLI/INI still possible | `127.0.0.1:8080` with host networking | Host-local clients; remote access needs an explicit `--web-host` plus HTTPS | Loopback bind and sign-in; `docker-compose.yml:7`, `docker-compose.yml:15` |
| Web checks | Target requests | Operator target, origin guard, bounded options | Default budget 10000, network-I/O deadline 10s, 1024 KiB prefix | Selected target; no imported ambient credentials | Private anonymous sessions, target certificates verified by default (`verify_tls`; `--insecure-tls`/`insecure_tls`/dashboard checkbox opt out and are recorded with findings), nonblocking TCP/TLS handshake, owned socket shutdown for reads, web log lines, coverage notes and the announcement line redact every query value of the URLs they quote (`redact_text` in `autopwn_suite/web/runtime.py`, which ends a URL at ASCII whitespace only; the target as typed goes through `redact_target`); `bounded_request` in `autopwn_suite/web/http.py`, `read_response` in `autopwn_suite/web/transport.py` |
| Evidence replay | Restricted request capability | Stored finding -> validated plan; reject submitted plans/body | Same origin, GET/OPTIONS/TRACE, at most 12 requests, four concurrent verifications | Recorded target/operator | Fresh anonymous sessions, no redirects, prefix cap and network deadline; certificate verification follows the finding's recorded `verify_tls` (default true; generated curl PoCs add `--insecure` only when it was recorded false); standalone downloads embed the same transport; `verify_plan` in `autopwn_suite/web/poc_runtime.py`, `read_response` in `autopwn_suite/web/transport.py` |
| Notifications | SMTP/webhook credentials/reports | Explicit CLI or enabled dashboard settings; offline gates | Configured recipients, secret references only | Selected receiver | SMTP certificate-chain and hostname validation before login, timeouts and enable/offline gates; the SMTP password and webhook URL may come from `*_FILE` credential files; the dashboard webhook event and email show the redacted target (`ScanJob.public_target`, `redact_target`), the email also lists web findings with every query value of their URL and evidence redacted (`redact_target`, `redact_text`) and the event only counts them; failed webhook and email deliveries, including the settings test buttons, log the exception class (and the HTTP status of a webhook) only (`delivery_error_summary`), because request errors quote the URL and SMTP replies name hosts and accounts; neither the CLI webhook nor the dashboard webhook follows redirects, so a 307/308 cannot re-send the report or event to another origin; with a signing secret the dashboard adds an HMAC-SHA256 of the time and the body, so a receiver can refuse forged and replayed events, and the Slack and Teams formats take no markup from the scan (`_webhook_body`); `autopwn_suite/report.py:78`, `_post_webhook` and `_smtp_connection` in `autopwn_suite/web_ui.py` |
| Contributor CI | Candidate source execution | PR/push -> hosted tests/scanners | Read-only GitHub credentials, no publishing secrets | Runner/package providers | Explicit permissions, no persisted checkout credential; `.github/workflows/poetry-tests.yml:14`, `.github/workflows/security.yml:22` |
| CodeQL results | Authority to publish code scanning results for a pull request, including a fork's | PR analysis with a read-only token -> SARIF artifact -> trusted default-branch workflow_run; the pull request, commit and category come from the API and fixed values | Only an open `main` pull request whose current test merge commit was analyzed | GitHub code scanning API | Write job never checks out PR code and validates the artifact as data; `.github/workflows/codeql.yml`, `.github/workflows/codeql-upload.yml` |
| Binary build | Standalone executables and a per-binary SBOM | Validated source archive -> `scripts/build_binary.py`: SHA-256-pinned CPython and hash-pinned PyInstaller build on each hosted runner, run twice -> smoke test on that runner | Runner-temp artifact, then signed release assets | Read-only build runners; no registry or OIDC secrets | Hash-pinned inputs, two identical builds required, a smoke test per binary, so a rebuilt binary can be compared with the signed `SHA256SUMS`; the Windows binary is Authenticode-signed afterwards (next row), the macOS binary is not notarized; `.github/workflows/build-binary.yml`, `scripts/binary_sbom.py` |
| Authenticode signing | Windows publisher identity of the Windows binary | Double-built exe -> workflow artifact -> SignPath (for a stable release: origin verified against a GitHub-hosted run of this repository, and an approver's approval) -> signed exe -> signature, same-build and smoke checks -> Cosign signing job | Signed `autopwn-suite-vVERSION-windows-amd64.exe` in the release | SignPath, SignPath Foundation's certificate, Windows users | Only the `authenticode` job holds `SIGNPATH_API_TOKEN` (environment `signpath`), with `contents: read` and `actions: read`; a signed stable release must verify as SignPath Foundation; until SignPath has imported that certificate a reviewed switch (`STABLE_RELEASES_SIGNED`) publishes a stable release's binary without an Authenticode signature, and a failed signing never does; `scripts/authenticode.py` refuses a signed file that differs from the build outside the signature; nothing is pushed to Docker Hub or uploaded to the GitHub release before the job succeeds (PyPI and the AUR publish from `publish-pypi.yml` independently); `.github/workflows/publish-docker.yml:88` |
| PyPI publication | Wheel and source distribution authenticity | Validated source archive -> same security gates -> build twice with identical bytes -> clean-install smoke test -> trusted publishing | PyPI project `autopwn-suite` | PyPI, `pip` users | Only the final job has `id-token:write` and the `pypi` environment; no stored token; PEP 740 attestations; uploads are immutable, and a re-run of a failed release run skips files already on PyPI without comparing them (check their hashes against the run's `pypi-dist` artifact); the `pypi` environment admits only `v*` tags, so a run from `main` cannot publish; `.github/workflows/publish-pypi.yml` |
| AUR publication | Arch Linux package recipe (`PKGBUILD`, `.SRCINFO`) | Stable release on PyPI -> `packaging/aur/PKGBUILD` filled with its version and sdist sha256 -> `makepkg` build, install and smoke test in a digest-pinned `archlinux` container with no secret -> SSH push | AUR package `python-autopwn-suite` | AUR, Arch users who build it | Only the `push` job has `AUR_SSH_PRIVATE_KEY` (environment `aur`, `v*` tags and `main`); it checks out no code, runs only `git` and pins the AUR host key; `makepkg` rejects an sdist that does not match PyPI's digest; build-job packages come from the signed Arch repositories, not hash-pinned; `.github/workflows/publish-aur.yml` |
| Release validation | Versioned source archives/VEX | Valid tag, versions, origin/main ancestry | Runner-temp assets from exact tagged commit | Read-only validation job | Empty staging/existing-assets refusal; `scripts/release_assets.py:97`, `.github/workflows/publish-docker.yml:24` |
| Release build | Image archives and per-architecture SBOMs | Validated commit's immutable source-archive handoff -> isolated amd64/arm64 builds -> scans | Runner-temp image/SBOM/reports | Read-only build runner; no registry/OIDC secrets | Source policy and actual image SCA precede push; `.github/workflows/publish-docker.yml:187` |
| Registry push | Distribution capability | Successful build/scan artifacts only | `docker.io/gamehunterkaan/autopwn-suite:<version>` | Docker Hub | Docker publishing secret only; the GitHub token can only read the repository; `.github/workflows/publish-docker.yml:261` |
| OIDC signing | Image digest and manifest authenticity | Push digest + archived source/SBOM/VEX -> verified signatures | Exact SHA-256 image digest and asset hashes | Registry/Sigstore, downstream verifiers | contents:read, id-token:write, registry signing access; `.github/workflows/publish-docker.yml:301` |
| Supporting archive | Grouped SBOMs, VEX, notes and any backfill findings | Validated regular staging files -> fixed-order ZIP -> verify member hashes before staging cleanup | One versioned security ZIP plus its member inventory in the signed manifest | Release consumers; GitHub notes step reads one known member without extracting the archive | No additional credentials, code execution or report suppression; `scripts/release_assets.py:213` |
| GitHub publication | Release assets/notes | Successfully signed artifact handoff | Version-associated assets, no overwrite flag | GitHub release API/users | contents:write only; no checkout, OIDC or registry credentials; `.github/workflows/publish-docker.yml:373` |
| Existing-release snapshot | Original OCI index/source identity | Protected-main dispatch; validated tag; caller-supplied original SHA-256 must match registry index bytes | Versioned image-index snapshot and original amd64/arm64 digests | Read-only validation job | HTTPS plus index content hash, fixed official repository and exact platform selection; `.github/workflows/backfill-release-signatures.yml:27`, `scripts/release_assets.py:23` |
| Existing-image inventory | SBOM and current SCA/policy findings | Pull/save original child digest; no image execution; verify platform, source-revision/version labels and repository digest | Per-platform SBOM, SCA, policy and backfill JSON | Read-only inventory jobs; later public release consumers | Missing/error reports fail; completed findings are retained, not waived; `.github/workflows/backfill-release-signatures.yml:82`, `scripts/release_assets.py:60` |
| Backfill publication | Authenticity of existing software and current assessment metadata | Inventory records bind original source/index/platform digests; manifest explicitly denies security clearance or rebuild | Original image digest receives a signature; all metadata hashes receive a signed manifest | Registry signature storage, Sigstore and GitHub release consumers | Separate read/OIDC/registry signing and release-write upload jobs; no Docker build, retag or image push step; `.github/workflows/backfill-release-signatures.yml:136`, `.github/workflows/backfill-release-signatures.yml:183` |

Uninstalling (`uninstall.sh`, `pip uninstall`, deleting a binary) never removes the per-user
data directory, which holds the administrator hash and plaintext integration settings; delete it
explicitly. Importing the CLI imports web_ui and creates its effective data directory (owner-only
where the platform supports it) before
argument parsing, unless it cannot (an unwritable `HOME` does not stop `--version` or `--help`; the
dashboard then fails when it first writes there); dashboard startup loads the JSON files later
(the imports in `autopwn_suite/cli.py`, `_DATA_DIR` in `autopwn_suite/web_ui.py`, `start_server`).
The administrator account file is created, and its random first password printed
once, when the dashboard application is built (`install_auth`), before the
scheduler thread starts. The normal Python API does not start the dashboard. The installed command does not chdir,
whereas the root daemon does. Actual Windows ACLs, volume host backing paths,
OS temporary directories, selected executable and deployed firewall/proxy
configuration are unverified external resources; this model does not assume
their protection.

Authenticity backfills do not release new software or bypass new-release/rebuild
gates. They sign an already published image by immutable digest and append
inventories/reports with `rebuilt: false` and `security_clearance: false`.
Source checks still gate this path; completed existing-image findings remain
visible under signed hashes. Missing assessments or a changed original digest
stop it. A matching registry source label is an identity consistency check, not
independent reproducible-build proof. Operator review of the original expected
digest and trusted registry ownership remain prerequisites.

## 2. Threat model, trust boundaries and assumptions

Protect the scanner account's native/filesystem/network authority, observations,
operator browser, credential confidentiality, settings/schedule integrity,
database integrity and release identity. An untrusted target controls responses,
HTML, redirects, certificates and timing; it does not start with operator or
release authority. In v2.6.0 a reachable dashboard client receives administrative
API power without an application login; v2.6.1 and later require sign-in as
the single administrator first. A profile writer can also affect later
browser rendering. A network intermediary needs an applicable transport and
credential/report flow. A contributor can propose changes and exercise the test
runner, without entitlement to publishing credentials.

Trusted CLI/library/configuration users already possess their account authority.
Selecting a target/export path or powerful Nmap/NSE option is not by itself a new
attacker capability. The generated service runs root and the image declares no
USER; do not infer isolation from argv/shell=False or a container label.
Nmap target/owned-output validation and subprocess cleanup are independent from
the dashboard administration boundary. Since v2.7.0 the dashboard accepts no free-text Nmap options: it builds
the arguments from a fixed technique list, a port-specification grammar (numbers 1-65535, ranges and comma
lists), a 0-9 version intensity and booleans, and refuses a non-empty `nmap_flags` with HTTP 400, so a
signed-in dashboard user cannot name a file (`-oN /etc/cron.d/x`, `-iL`, `--excludefile`) or run NSE scripts and
their arguments (`--script http-fetch`, `--script-args`). Those native options remain trusted operator
functionality of the command line and the Python API only.

External provider data enters NVD parsing, local DB updates and exploit-reference
storage. NVD requests do not follow a redirect (it is a failed request, so the
`apiKey` header is never sent to another host), leave out rejected CVEs
(`noRejected`), and before a retry wait for the `Retry-After` of a 429 or 403 answer
or for a pause that doubles, at most 30 seconds (`_query` and `_retry_delay` in
`autopwn_suite/nist_search.py`). The `auto` source searches a local mirror updated within 7 days instead of
NVD; a copied mirror sets that time, but one without a zone or ahead of now is never fresh. Mirror updates
download only the official NVD feeds over HTTPS, with each feed's size and SHA-256 from its `.meta` checked.
Besides the explicit update, the CLI updates a mirror that is a day old before an `auto` scan, and the dashboard
does so in the background (setting `vulnerability_db_auto_update`, on by default) at most once an hour, never in
offline mode, while a scan runs or for a first download. Database readers use read-only snapshots (opened
read-only, with `query_only` on and `trusted_schema` off) and parameterized operations;
updates validate/stage/replace. A scan searches the local database for up to four services at
once (`each_lookup` in `autopwn_suite/nist_search.py`), each on a reader of its own; a lookup whose reader
finds a database other than the scan's snapshot (replaced by an update) runs again on the scan's own reader. A mirror copied from another system is not
validated again as a whole, so each stored record is inflated with a size limit
(16 MiB, and 256 MiB for all the records one search reads, so that many matching
records cannot add up to gigabytes of results; with four searches at once, 1 GiB) and type-checked when read, and a
malformed or oversized one fails the lookup as incomplete instead of crashing the scan. The CPE
applicability of a record (online or local) decides which findings are reported, so it is read without
trusting its shape: malformed entries are skipped and version numbers are compared in bounded parts
(`autopwn_suite/cpe_match.py`, fuzzed in `tests/unit/test_fuzz_inputs.py`). The CPEs Nmap reports for a
service decide which product's entries count, and Nmap fills some of their fields from the service's answer, so
a service can point its findings at another product's CVEs or away from its own, as its banner already could
through the product name and version. Only a part, vendor and product of a bounded allowlisted form are read
from them, and a malformed one is ignored (`service_products`, fuzzed in the same test and in
`scripts/fuzz/fuzz_nmap_xml.py`). The product of such a CPE, when it shares a word with the service's name, is
also sent to NVD as a second query (`virtualMatchString=cpe:2.3:*:*:PRODUCT`, `searchCPE` in
`autopwn_suite/nist_search.py`): only names of `[a-z0-9._-]` go into it unescaped, never a version, and it uses
the same HTTPS client, key, pacing, retries, page checks, cache and offline gate as the name search. Its results
are trusted like the name search's: NVD (or whoever controls a copied mirror) decides which records list a
product, and the applicability filter still decides which are reported. Offline, the mirror's `products` table,
built by the updater from each record's vulnerable CPE matches, answers the same query with the same per-record
and per-search size limits. A keyword search filters on the mirror's `descriptions` table, which the updater
fills with each record's lowercased English description, and reads only the matching records from `cves`, with the
same limits; a mirror without that table, or whose metadata does not show that its last update wrote it (an older
release would have left it stale), is searched through the descriptions in `cves` until its next update rebuilds it,
and in a copied mirror either decides which records a keyword search returns. A record's description decides too: a
CVE whose description says the detected release fixed the product is left out, so whoever controls a copied database
can hide a finding through either, and the patterns that read the description run in linear time
(`_named_as_fix` in `autopwn_suite/searchvuln.py`, fuzzed in the same test). Advertised feed hashes and feed bytes share the
same provider HTTPS boundary, not an independent signature
(`autopwn_suite/vulnerability_db.py:318`). Downloads save bytes without executing them.
Replay validates a generated recorded-evidence plan; it does not accept arbitrary
client-supplied code/plans. Those controls do not extend automatically to core web
requests, browser rendering, SMTP or host storage.

The charset that a crawled page declares is untrusted input too: the crawler looks for it in the first 1,024 bytes only
and uses it only if it names a common web encoding (`_page_text` in `autopwn_suite/web/crawler.py`). The charset in a
response's `Content-Type` is held to the same encodings and UTF-16; any other is read as UTF-8 (`read_response` in
`autopwn_suite/web/transport.py`).

Text that a scanned host or a data provider controls is untrusted output as well as untrusted input: response
headers and crawled links, Nmap banners, hostnames and script output, the names in a target's certificate, NVD and
local-database records, Exploit-DB metadata. Since v2.7.0 it becomes one line without control, bidirectional or
zero-width characters where it enters (`printable` in `autopwn_suite/text.py`: the web finding, the web log line and
coverage note, the Nmap XML parse and Nmap's failure message, the certificate names, the NVD record and the local
database's update time) and again where the CLI prints it (`console_safe` in `autopwn_suite/logger.py`, which also
escapes Rich markup), so the console, the saved txt, svg and html reports, the webhook and email reports, the
dashboard job log and the JSON a client reads carry the same text. A URL cannot lose those characters, because a
replay and a downloaded PoC must send the request that the scan sent: `wire_url` (`autopwn_suite/text.py`, applied by
`redact_url` and `finding`) percent-encodes them as the HTTP client does, so the URL of a finding, the recorded
requests, observations and redirect chain, the target and the generated curl and Python PoCs are plain text that
names the same request. Nmap script output and the OS fingerprint keep their line feeds and nothing else. A target can
therefore no longer forge a result line or drive the operator's terminal through this text; it can still write
misleading words, and what a given terminal does with other Unicode characters is not covered. The response headers
that a dashboard replay records (`autopwn_suite/web/poc_runtime.py`, also the standalone PoC) are shown JSON-encoded and
HTML-escaped and are not cleaned.

A target also controls the HTML that the web checks parse, and the HTML parser refuses some malformed pages (which ones
depends on the Python patch version). The crawler, the content checks, the host-header probes and the reflected
XSS check record such a page as incompletely analysed and go on, so the scan is reported as partial; what the page holds
is not checked there (`tests/unit/test_web_rejected_markup.py`).

Self-update (`--check-update`, `--apply-update`) trusts the GitHub repository that the operator names (by default
`GamehunterKaan/AutoPWN-Suite`; `--update-repo` or `AUTOPWN_UPDATE_REPO` change it) with the authority to change the
code that runs next: a fast-forward brings in whatever that repository publishes, and the update path verifies no
signature, so the signed release artifacts in [Releasing](RELEASING.md) remain the way to check authenticity. The
commands are explicit and one-shot, never run during a scan and refuse with `--offline` or `--vuln-source offline`.
They send only GET requests
to `api.github.com` and `git fetch` over HTTPS to `github.com`, and they change a checkout only when git's top-level
directory is the package's parent, the working tree is clean and the update moves the checkout forward: a
fast-forward on a branch, and on a detached HEAD a checkout of the release tag only when HEAD precedes it, so an
update never returns a checkout to an older release. Since v2.9.0 an installation that pipx, uv or pip made
is updated by that tool instead (`install_method` recognizes it by the marker file that pipx or uv leaves in its
environment, or by the package installed in the running virtual environment): `pipx upgrade`, `uv tool upgrade`
or `python -m pip install --upgrade autopwn-suite==VERSION`, as argument lists without a shell, wheels only so that
no package's build code runs, for the PyPI release of `GamehunterKaan/AutoPWN-Suite` only, and only forward. It
trusts PyPI's `autopwn-suite` project and the dependencies' latest compatible releases as the first installation
did (no hash lock; PyPI's PEP 740 attestations are not checked). VERSION is the release tag without its `v` only
when it is plain dotted numbers, so the tag cannot add a pip option or another requirement. An installation that
another account owns (`install.sh`'s, root's) needs `sudo autopwn-suite --apply-update`; the dashboard never runs a
package manager as root, because the network reaches it. On Windows the update is refused with the command to
run after exit: pip cannot replace the running `autopwn-suite.exe` and failed halfway in testing, leaving the
environment without the package. A standalone binary and the Docker image are refused with the release page or the
`docker compose` command; a binary that replaced itself would have to verify the release's Sigstore signature to
be as safe as the manual download, and a container would need the Docker socket. The release tag,
commit and URL that GitHub returns are printed through `console_safe`, and error messages carry fixed text, not
exception or git output. The repository (OWNER/REPO in GitHub's character set), the branch and the release tag
(a plain git name that cannot start with `-`) are checked against an allowlist before they reach a URL or `git`,
the commit ID that GitHub returns reaches `git` only as a full hexadecimal object name,
and a GitHub response that is not a JSON object is an unexpected response, not a crash.

The dashboard offers the same check and apply to the signed-in administrator (Settings). Its update routes
require sign-in, and the two POST routes the CSRF token, like every other route. With automatic checks on (the
default; a Settings checkbox, `update_auto_check`, turns them off and the server then refuses a check the page marks
automatic), a check runs when a dashboard page opens and then at most every 6 hours (the server records when it last
asked and refuses an automatic check sooner, by its own clock, so a page whose clock is wrong cannot make it ask
more often); a check also runs on request. An apply runs only on request, after a confirmation in the page. A request can choose only the channel, from the allowlist `release` and
`commit`: the repository is the server's `AUTOPWN_UPDATE_REPO` or the default, and the commit channel always follows
`main`, so a signed-in session cannot point the server at another repository or at a fork's `pull/N/head` ref. Both
routes refuse in offline mode, and offline mode cannot be switched on while one runs. An apply is also refused while
a scan, web verification or database download runs, because a running job keeps the code it loaded. Responses carry
a stable code and fixed text, never the error's message; the page shows the tag and commit that GitHub returns as
text and links only to `https://github.com/` URLs. An applied update takes effect when the operator restarts the
dashboard. The server records its checkout's commit (or its installed package's version) when it starts; while an
update is applied, and whenever the commit or version on disk differs from that one (an update from the dashboard,
`--apply-update`, git or a package manager), it refuses new scans,
resumes and web verifications and postpones scheduled scans (the decision is made under the same lock that claims
an apply, so the two cannot overlap), because a run would mix the code the process loaded
with data files the update changed on disk (user agents, the discovery word list, PoC sources, language catalogs).
Scans already running continue. The page files are read from disk per request, so the page asks the operator to
restart before reloading it. When an update changes a dependency file, the CLI and the page say to install the
dependencies again; nothing is installed automatically.

Security objectives are: preserve data/code separation; prevent unsolicited
credential disclosure and target-to-host/browser authority gains; restrict
dashboard ingress to operators; protect persistent configuration/backups; enforce
origin/method/count/byte limits; expose partial results; and publish only selected
reviewed bytes bound to expected signer identity. Strict offline mode suppresses
online integrations and web checks but selected Nmap traffic remains expected.
A dashboard settings file that cannot be loaded (not JSON, not a JSON object, or a
wrong-typed `offline_mode`, `update_auto_check`, `email` or `webhook`) may have had offline
mode on, so the dashboard then starts offline (`_load_settings`) until Settings saves a
valid file. A loadable file that holds an unknown key or a wrong-typed `nist_api_key`,
`language` or notification field loads without it and that value takes its default; a copy
of the file is kept (`_checked_settings`).
Native hostname/NSE behavior is still an operator obligation
(`StartScanning` in `autopwn_suite/cli.py`, `_offline_enabled` in `autopwn_suite/web_ui.py`,
the offline-mode row of [Architecture](ARCHITECTURE.md)).

Network-I/O deadlines now bound TCP establishment, TLS handshakes and HTTP
responses; OS DNS resolution remains outside them. Count/byte limits alone are
not deadlines. Web scan requests (core, crawl, directory, probes and evidence
replay) now verify target certificates by default; the opt-out
(`--insecure-tls`, INI `insecure_tls`, or the dashboard's "Accept untrusted
certificates" checkbox) is explicit and recorded with each finding. TLS
diagnostics (`autopwn_suite/web/tls.py` and the TLS plans in
`autopwn_suite/web/poc_runtime.py`) still inspect untrusted certificates and legacy
protocols without trusting them and send no HTTP request or credentials; that
is scanner functionality, not a trust decision. Atomic JSON
replacement is not encryption or user isolation. A saved profile is not a saved
job checkpoint. Displayed localhost URLs are not access control, and neither was
the CORS middleware that v2.6.0 enabled; the dashboard since v2.6.1 no longer
enables CORS and rejects mismatched `Origin` headers.
Tag ancestry is not proof of human review. A configured signing/SBOM workflow is
not evidence that historical artifacts were signed or inventoried. No private
credential files or deployed targets were accessed for this model.

## 3. Attack surface, mitigations and attacker stories

The first five rows refer to the independently validated v2.6.0 assessment;
remaining rows are threat scenarios and control analysis, not new findings.

| Priority | Scenario and capability gain | Prerequisites | Impact | Existing controls | Mitigation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Medium / fixed in v2.6.1 | Reachable client gains dashboard administrative operations | Untrusted client reaches the listener and then obtains the shared administrator password or a session; v2.6.0 needed no credential | Read/change integrations/jobs, invoke native scanner authority | Since v2.6.1: loopback default bind; sign-in on every route by default; scrypt password hash; 8-hour server-side revocable `HttpOnly`/`SameSite=Strict` sessions; per-session CSRF token on non-GET requests; `Origin` check; failed-login throttling with bounded hashing slots; HTTPS required for non-loopback clients; no-store/nosniff/frame-deny headers | Keep the default loopback bind, provide HTTPS and a firewall/VPN for remote access, protect the printed first password, rotate with `--web-reset-account`. Residual: one shared account, no MFA, plaintext-at-rest settings, operator-provided HTTPS | `install_auth` in `autopwn_suite/web_auth.py`, `_build_app` in `autopwn_suite/web_ui.py`, `tests/unit/test_web_auth.py`, `tests/unit/test_web_auth_ui.py`; advisory AUTOPWN-SA-2026-001 |
| Medium / fixed in v2.6.1 | Profile description becomes operator-origin script | Profile writer + later operator view | Browser-origin authority | Name, description, mode, speed and IDs escaped on rendering | Upgrade to v2.6.1 or later; retain trusted dashboard access | `renderProfiles` in `autopwn_suite/web_ui_static/app.js`; AUTOPWN-SA-2026-002 |
| Medium / fixed in v2.6.1 | SMTP intermediary captures login/report | Email enabled + active intermediary/forged endpoint | Credential/report disclosure | Validating SSL context on implicit TLS and STARTTLS before login | Upgrade to v2.6.1 or later; trust private SMTP CAs explicitly | `autopwn_suite/report.py:78`, `_smtp_connection` in `autopwn_suite/web_ui.py`; AUTOPWN-SA-2026-003 |
| Medium / fixed in v2.6.1 | Core web probe sends ambient credentials | Applicable matching/default credential entry | Credential disclosure | Private sessions ignore environment and strip auth/cookie headers across core, probes and replay | Upgrade to v2.6.1 or later; preserve anonymous diagnostic transport | `bounded_request` in `autopwn_suite/web/http.py`, `read_response` in `autopwn_suite/web/transport.py`; AUTOPWN-SA-2026-004 |
| Medium / fixed in v2.6.1 | Trickle response retains workers despite Stop | Selected hostile target streams below inactivity timeout | Worker/verification-slot exhaustion | One network-I/O deadline, pollable TCP/TLS establishment, owned socket shutdown, joined watchdog, resumable timeout state | Upgrade to v2.6.1 or later; DNS remains OS-controlled | `read_response` in `autopwn_suite/web/transport.py`, `verify_plan` in `autopwn_suite/web/poc_runtime.py`; AUTOPWN-SA-2026-005 |
| Default change in v2.6.1 | Web scan accepts a forged or untrusted target certificate | Active intermediary or a target with an expired/self-signed certificate | v2.6.0 web requests did not verify certificates, so certificate checks could not reveal an altered connection | `verify_tls` defaults to true for core, crawl, directory, probe and replay requests; verification failures are reported as incomplete coverage; the explicit opt-out is recorded with findings and honored by generated Python/curl PoCs | Use `--insecure-tls` only for trusted lab targets; this is a breaking default for existing self-signed scans. TLS diagnostics intentionally inspect untrusted certificates without trusting them | `bounded_request` in `autopwn_suite/web/http.py`, `autopwn_suite/web/options.py`, `verify_plan` in `autopwn_suite/web/poc_runtime.py`, `autopwn_suite/web/poc.py` |
| High-impact hypothesis | Malicious dependency/action executes during privileged publication | Compromised dependency or approved automation; actual job authority needed | Distribution compromise | Read-only PR jobs, pinned tools/actions, secret-free builds, separate push/sign/upload | Review provenance, require all gates and non-author human; inspect artifacts | `.github/workflows/security.yml:20`, `.github/workflows/publish-docker.yml:187`, `main` branch protection |
| High-impact hypothesis | Forged/replaced artifact trusted by consumer | Distribution channel compromise; verifier omits expected identity/digest | Execute substituted release | Signed hashes/digest and exact issuer/workflow verification design | Follow release verification; never trust mutable tags alone | `scripts/release_assets.py:201`, `docs/RELEASING.md:1` |
| Conditional backfill hypothesis | A moved image tag or hidden assessment is incorrectly attested as the original safe release | Altered registry tag, omitted report or operator trusts signature as security clearance | False provenance or unsafe reliance on known-vulnerable bytes | Expected original index digest must match; exact source/platform labels and report inventory validated; signed records deny security clearance | Independently record the original digest, verify the dedicated workflow identity, inspect signed findings and remediate before new releases | `.github/workflows/backfill-release-signatures.yml:44`, `scripts/release_assets.py:60`, `scripts/release_assets.py:153` |
| Medium hypothesis | Local/backup reader obtains plaintext settings/INI/evidence | Host/volume/file access beyond intended scanner account | Secret/evidence exposure, future schedule changes | Host ACLs/ingress; atomic replacement; the dashboard files are created with mode `0600` on POSIX and a file from an earlier release is restricted to `0600` when the dashboard starts (an existing data directory keeps its mode); the dashboard account file stores a salted scrypt hash, not the password | Owner-only storage, encrypted backups, rotation, dedicated account; supply NVD/SMTP/webhook secrets through `*_FILE` credential files instead of stored settings | `_SETTINGS_FILE` in `autopwn_suite/web_ui.py`, `autopwn_suite/daemon/daemon_installer.py:389`, `docs/SECRETS.md:1` |
| Conditional parser/provider hypothesis | Malformed target/feed data crosses interpreter/storage boundary | Selected target/provider response | Parser denial of service or data corruption; execution requires further evidence | argv, XML parsing, an allowlisted form for the vendor and product of a service's Nmap CPEs, origin checks, parameterized DB, staged updates, sanitized paths, CWE IDs through an allowlist and fixed-phrase substring tests for a CVE's categories (no regular expression on provider text) | Preserve limits, review parsers/schema changes and regressions | `autopwn_suite/nmap_backend.py:99`, `autopwn_suite/vulnerability_db.py:250`, `autopwn_suite/vulnerability_db.py:123`, `autopwn_suite/getexploits.py:131` |
| Medium hypothesis | A hostile or compromised update repository changes the code the operator runs | The operator runs `--apply-update`, or Apply update in the dashboard, against a repository whose publisher is malicious or compromised: the default upstream, or one chosen with `--update-repo` or `AUTOPWN_UPDATE_REPO` | Code runs with the scanner account's authority at the next start | Explicit one-shot command or a confirmed click, never automatic and refused in offline mode; HTTPS to GitHub; clean working tree and forward moves only; a copy that is not a checkout of this project is updated only by the package manager that installed it, from PyPI's upstream releases, wheels only, never as root from the dashboard and never on Windows while it runs; repository, branch and tag names, and the version that reaches pip, are checked against an allowlist; the dashboard can choose only the channel, not the repository or branch | Keep the default repository, review `git log` (or the release notes) after an update and, where authenticity matters, verify the signed release artifacts ([Releasing](RELEASING.md)); a checkout's release update verifies the signed release manifest (Self-update verification above), while the commit channel and the package managers verify no signature | `apply_update`, `_local_commit`, `install_method` and `apply_package_update` in `autopwn_suite/update_checker.py`, `main` in `autopwn_suite/cli.py`, `_requested_update`, `_claim_app_update` and `_update_hold` in `autopwn_suite/web_ui.py`; `tests/unit/test_web_update.py` |
| Controlled boundary | Arbitrary replay/write or download execution | Client tries to submit a plan/foreign origin; operator separately executes attachment | No new capability established through reviewed replay/download interface | Empty-body requirement, generated plan validation, origin/header/method limits; downloads not executed | Preserve these independent controls and tests | `api_web_verify` and `api_web_poc` in `autopwn_suite/web_ui.py`, `autopwn_suite/web/poc_runtime.py:34` |

Review new features and breaking changes against this table before release.
Update concrete paths, actors and invariants when configuration, authentication,
HTTP transport, persistence, native execution or release privileges change.
Track actual findings in [advisories](SECURITY_ADVISORIES.md) with affected/fixed
versions. Do not turn an unresolved scenario into a VEX not-affected claim.

## 4. Severity calibration (Critical, High, Medium, Low)

- **Critical:** credible unauthenticated compromise of widely deployed scanner
  hosts or trusted release distribution, with a demonstrated authority gain and
  few prerequisites. A theoretical dangerous function alone does not qualify.
- **High:** likely theft of privileged credentials or host execution across a real
  untrusted boundary, with evidence establishing exposure and capability gain.
  Compromised operator credentials are an initial compromise, not proof that an
  ordinary operator feature is vulnerable.
- **Medium:** meaningful confidentiality/integrity/availability impact requiring
  dashboard exposure, saved-profile interaction, applicable ambient credentials,
  active interception or a selected hostile streaming target. These conditions
  calibrate the existing five findings; impact alone does not establish likelihood.
- **Low:** limited information leakage or recoverable disruption without a
  substantial new capability; remaining trust/configuration prerequisites must
  still be stated. Pure self-effects within already authorized operator power,
  ordinary configuration flexibility and unsupported exposure assumptions are
  not findings.

Confidence describes evidence quality, separately from severity. Live exposure,
actual credentials, deployed ACLs and completed signed publication remain
unverified. The snapshot below hashes non-Markdown source/configuration inputs
in sorted repository-path order as path-NUL-bytes-NUL, excluding ignored files.
It identifies the inspected architecture inputs, not a signed software release.
It was computed before the later changes (shipped in v2.6.1) described in the
introduction and has not been recomputed for them.

Repository: target_sha256_f4729301817a49c0c92d2ef33ffd0bd514e1296e7084a6d623842b3beb1924f8
Version: snapshot:20c879da020b48ee48617f94870a31eaa3ead8ab6b2a900c9cb3cc587e116144
