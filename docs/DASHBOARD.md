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

![Scan Running](../images/screenshots/scan-running.png)

## Signing in

The dashboard requires a login. On first launch the server creates an `admin`
account with a random password and prints both once in the terminal; only a scrypt hash of the
password is stored in `web_ui_auth.json` (inside `AUTOPWN_DATA_DIR`, or the per-user data directory by
default). Change the username and password after signing in under **Settings → Account**. If you
forget the password, run `autopwn-suite --web-reset-account` on the server to restore `admin`
with a new random password and sign out all sessions. Remote access requires HTTPS (or set
`AUTOPWN_WEB_SECURE_COOKIE=1` behind a TLS-terminating proxy that passes the browser's `Host` header
through, or sign-in is refused as cross-origin); localhost works over plain HTTP.

## Features

- **Multiple concurrent scans** - Launch and monitor several scans at the same time
- **Live terminal output** - Watch nmap commands and results in real time via SSE
- **Scan progress** - Live Nmap stage percentages, completed CVE lookup counts and target completion counters. The bar follows the current stage; stages without a reported percentage show ongoing activity. Stopped and failed scans retain their last measured progress.
- **Slow speeds** - Speed 0, 1 or 2 raises the timeout to fit the selected ports, and a hint below the speed names the new value. A timeout that you typed or that a profile holds is kept, with a warning when it is too short
- **Scan profiles** - Save and reuse scan configurations (technique, speed, timeout, ports, version intensity, OS detection, evasion)
- **Web security dashboard** - Select application checks, inspect captured evidence and remediation, download PoCs, and explicitly replay recorded checks
- **Scheduled scans** - Set up recurring scans on a cron schedule with automatic profile loading
- **Scan techniques** - Choose between TCP SYN, TCP Connect, UDP, Window, ACK, FIN, Xmas, Null and Maimon scans
- **No free-text Nmap options** - Since v2.7.0 the dashboard builds the Nmap arguments only from its own controls (scan technique list, ports, version intensity, OS detection, speed, timeout and mode). It has no box for Nmap options, so it cannot be made to run NSE scripts or to read or write files through Nmap, and the API refuses a non-empty `nmap_flags`. The ports field takes numbers from 1 to 65535, ranges and comma lists (`22,80,1-1000`). A profile saved by an earlier release with Nmap options is kept but not used: its scheduled scans are disabled (when they next come due, or when you save the profile again, which removes the options), and you enable the schedule again by hand afterwards. Custom Nmap flags remain available to the trusted command line (`--nmap-flags`) and the Python API (`nmap_args`)
- **Evasion mode** - Fragmented packets, spoofed source port and padded data length
- **Email notifications** - Get notified on scan completion with inline result summaries
- **Webhook notifications** - Post scan results to any webhook endpoint
- **Persistent settings** - All settings, profiles and schedules are saved to disk
- **Configurable via environment variables** - Set host, port and data directory without touching code

The controls of the web checks, resuming a scan, and the Web Security tab are described in
[Web application checks](WEB_CHECKS.md#dashboard-controls-and-verification), the update section in [Updating](UPDATING.md), and the REST API in
[Interfaces](INTERFACES.md#http-api).

![Scan Profiles](../images/screenshots/profiles.png)

![Scheduled Scans](../images/screenshots/schedules.png)
