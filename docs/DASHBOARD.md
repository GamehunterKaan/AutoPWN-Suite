# Web dashboard

Launch the web dashboard:

```console
autopwn-suite --web
```

The dashboard listens on `127.0.0.1` by default. With a custom host and port:

```console
autopwn-suite --web --web-host 0.0.0.0 --web-port 3000
```

Listening beyond localhost exposes the sign-in page to the network. Remote clients must then use HTTPS (terminate TLS in a reverse proxy that passes the `Host` header through, e.g. nginx `proxy_set_header Host $http_host;`, which keeps a non-default port, set `AUTOPWN_WEB_SECURE_COOKIE=1`, and firewall the service). Inside containers, `-p 127.0.0.1:8080:8080` keeps the published port off the network, but a port published from Docker's bridge network reaches the dashboard from the bridge gateway, which is not loopback, so sign-in over plain HTTP is refused. For plain-HTTP sign-in on the Docker host use host networking with `AUTOPWN_WEB_HOST=127.0.0.1` (as `docker-compose.yml` does); otherwise put a TLS reverse proxy that keeps the `Host` header in front and set `AUTOPWN_WEB_SECURE_COOKIE=1`.

The dashboard answers only requests for `localhost`, an IP address, the `--web-host` name, or a name listed in
`AUTOPWN_WEB_ALLOWED_HOSTS` (comma-separated, without scheme or port, e.g. `AUTOPWN_WEB_ALLOWED_HOSTS=autopwn.example.com`),
so that a web page cannot reach it through a name of its own (DNS rebinding). Behind a proxy
(`AUTOPWN_WEB_SECURE_COOKIE=1`) every name is accepted until you list the ones your proxy serves; list them.

![The Active scans tab while a network scan runs: its hosts in the middle, the selected host on the right](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/images/screenshots/scan-running.png)

## Signing in

The dashboard requires a login. On first launch the server creates an `admin`
account with a random password and prints both once in the terminal; only a scrypt hash of the
password is stored in `web_ui_auth.json` (inside `AUTOPWN_DATA_DIR`, or the per-user data directory by
default). Change the username and password after signing in under **Settings → Dashboard account**. If you
forget the password, run `autopwn-suite --web-reset-account` on the server to restore `admin`
with a new random password and sign out all sessions. Remote access requires HTTPS (or set
`AUTOPWN_WEB_SECURE_COOKIE=1` behind a TLS-terminating proxy that passes the browser's `Host` header
through, or sign-in is refused as cross-origin); localhost works over plain HTTP.

## Finding your way around

Each tab is divided into numbered panes. The page fills the window, and the panes scroll on their own.

- **Active scans** - Start a scan, pick a scan from the list, and follow it: its hosts with their open ports and CVEs,
  the hosts that wait their turn, and its output. **All options** opens every setting of the form.
- **Hosts** - The latest results of every host. Filter them by text, port or severity, and sort them by column.
- **Vulnerabilities** - The CVEs that the latest scan of each host found, with score and service, filtered by severity,
  host and category. A later scan of fewer ports finds fewer CVEs: choose the earlier one under **Scan** to see all that it found.
- **Web security** - Findings of the web checks with their evidence, and how much each check covered. With findings of
  more than one scan in the list, each shows its age.
- **Terminal** - The output of all scans, with a text filter. Its times are in the time zone of your browser.
- **Settings** - Account, language, updates, CVE data, profiles, schedules and notifications.

Selecting a host shows its details next to the list: its CVEs by service, its open ports and its web findings, with
**Rescan** and exports. **Rescan** puts the host, or its name if it was scanned by name, into the scan form with the
settings of its scan, for you to check and start. Under it, **exposure** sums up the severities and open ports of all hosts of the scan or of the Hosts tab; click a
port to show only the hosts that have it open, which writes for example `:22/tcp` into the filter. A colored line under a port number marks the worst CVE found on it.

A mark in front of a scan or a host tells its state: `[*]` running, `[+]` finished, `[ ]` waiting and `[!]` stopped,
failed or incomplete. "no CVEs" means that the lookup found none for the services it could search for; "not checked"
means that no service of the host has a product and version to search for. The details of a host say it for each port.

The dashboard can be used from the keyboard:

| Key | What it does |
| --- | --- |
| `1` to `9` | go to the pane with that number |
| `z` | enlarge the current pane, or shrink it |
| `/` | filter the list |
| `n` | type a new target; `Enter` starts the scan |
| `Enter` | in a text field of a profile or schedule: save it |
| `Esc` | close or go back |
| `?` | show the shortcuts; clear **Use shortcuts** there to turn them off in this browser |

## Features

- **Multiple concurrent scans** - Launch and monitor several scans at the same time
- **Live terminal output** - Watch the scan's output in real time via SSE
- **Scan progress** - Live Nmap stage percentages, completed CVE lookup counts and the number of finished hosts. The bar has one segment for each host, or one for all of them above 60 hosts; stages without a reported percentage show ongoing activity. Stopped and failed scans retain their last measured progress.
- **Slow speeds** - Speed 0, 1 or 2 raises the timeout to fit the selected ports, and a hint below the speed names the new value. A timeout that you typed or that a profile holds is kept, with a warning when it is too short
- **Scan profiles** - Save and reuse scan configurations (technique, speed, timeout, ports, excluded hosts, version intensity, OS detection, evasion), in Settings or with **Save as profile** in the scan form
- **Excluded hosts** - Leave specific IP addresses, CIDR networks, IPv4 ranges or hostnames out of a scan (passed to Nmap as `--exclude` for network scans and enforced directly for website-only scans and `--skip-discovery` runs). Available in the scan form, profiles and schedules (a schedule's list is added to its profile's list)
- **Web checks** - Select application checks, inspect captured evidence and remediation, download PoCs, and explicitly replay recorded checks
- **Scheduled scans** - Set up recurring scans with a saved profile, and switch them on and off from the Active scans tab. A schedule that runs at an interval first runs when one interval has passed since you saved it or switched it on; Settings shows when
- **Scan techniques** - Choose between TCP SYN, TCP Connect, UDP, Window, ACK, FIN, Xmas, Null and Maimon scans
- **No free-text Nmap options** - Since v2.7.0 the dashboard builds the Nmap arguments only from its own controls (scan technique list, ports, version intensity, OS detection, speed, timeout and mode). It has no box for Nmap options, so it cannot be made to run NSE scripts or to read or write files through Nmap, and the API refuses a non-empty `nmap_flags`. The ports field takes numbers from 1 to 65535, ranges and comma lists (`22,80,1-1000`). A profile saved by an earlier release with Nmap options is kept but not used: its scheduled scans are disabled (when they next come due, or when you save the profile again, which removes the options), and you enable the schedule again by hand afterwards. Custom Nmap flags remain available to the trusted command line (`--nmap-flags`) and the Python API (`nmap_args`)
- **Evasion mode** - Fragmented packets, spoofed source port and padded data length
- **Email notifications** - Get notified on scan completion with inline result summaries
- **Webhook notifications** - Post scan results to any webhook endpoint
- **Persistent settings** - All settings, profiles and schedules are saved to disk
- **Configurable via environment variables** - Set host, port and data directory without touching code

The controls of the web checks, resuming a scan, and the Web security tab are described in
[Web application checks](WEB_CHECKS.md#dashboard-controls-and-verification), the update section in [Updating](UPDATING.md), and the REST API in
[Interfaces](INTERFACES.md#http-api).

![The Scan profiles section of Settings with the form of a profile open](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/images/screenshots/profiles.png)

![The Scheduled scans section of Settings](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/images/screenshots/schedules.png)
