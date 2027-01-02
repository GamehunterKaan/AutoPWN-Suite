# Installation

AutoPWN Suite needs [Nmap](https://nmap.org/download.html) on `PATH` for network scans
(`sudo apt install nmap`, `brew install nmap`, or the installer from nmap.org on Windows).
Website-only dashboard scans do not need it, and the command line offers to install it
on first use. Every method below gives you the `autopwn-suite` command. Verify downloads
as described in [Releasing](RELEASING.md#consumer-verification).

## pipx or uv (recommended)

Needs Python 3.11.5 or newer. This keeps AutoPWN Suite and its dependencies in their own
environment on Linux, macOS and Windows:

```bash
pipx install autopwn-suite        # or: uv tool install autopwn-suite
pipx upgrade autopwn-suite        # update
pipx uninstall autopwn-suite      # remove
```

## Arch Linux (AUR)

The [`python-autopwn-suite`](https://aur.archlinux.org/packages/python-autopwn-suite) AUR
package is updated automatically with each stable release and pulls in Nmap. Install it with
an AUR helper (`paru -S python-autopwn-suite`) or `makepkg -si`, and update it through
pacman like other AUR packages, not with `--apply-update`.

## Standalone binary

Each [release](https://github.com/GamehunterKaan/AutoPWN-Suite/releases) attaches
single-file binaries that need no Python installation: `linux-amd64`, `linux-arm64`,
`windows-amd64.exe` and `macos-arm64`. Verify the signed `SHA256SUMS`
([how](RELEASING.md#consumer-verification)), then on Linux or macOS make the file
executable and run it:

```bash
chmod +x autopwn-suite-v2.14.0-linux-amd64
./autopwn-suite-v2.14.0-linux-amd64 --help
```

The binaries are checksum-verified and Sigstore-signed. The Windows binary of a stable release has no Authenticode
signature yet (see the [code signing policy](../README.md#code-signing-policy)), so Windows SmartScreen can show an
"unrecognized app" warning (**More info**, then **Run anyway**). The macOS binary is not notarized, so macOS may block the file until you run
`xattr -d com.apple.quarantine <file>`. Only do this for a file whose signature and
checksum you verified. Rename the file to `autopwn-suite` and place it on your `PATH`
if you want the short command.

## Linux system-wide
For a system-wide installation from a checkout (requires root privileges), use the provided script:
```bash
git clone https://github.com/GamehunterKaan/AutoPWN-Suite.git
cd AutoPWN-Suite
# Install as root
sudo bash install.sh
# Uninstall
sudo bash uninstall.sh
```

It creates a virtual environment in `/opt/autopwn-suite`, installs the package into it and
links `/usr/local/bin/autopwn-suite` to it. Run without `sudo`, the script asks for it only where needed and
the installation then belongs to your account, so `--daemon-install` refuses it and `sudo autopwn-suite`
would run files you can change; `sudo bash install.sh` makes the installation belong to root. When the daemon
already runs from that directory, the script needs `sudo` and changes nothing without it. `PREFIX`, `BINDIR`, `APPDIR` and `DESTDIR` are
honored. It installs only hash-verified packages: by default the lockfile's exact dependencies
(`REQUIREMENTS_FILE=requirements-locked.txt`; see [Building](BUILDING.md)).

`sudo bash uninstall.sh` removes the virtual environment, the daemon configuration, any `.venv.old` left
by an interrupted upgrade, and the command link; scan reports, downloaded exploits and `api.txt` stay in
`/opt/autopwn-suite` and their paths are printed.

## From source
```bash
git clone https://github.com/GamehunterKaan/AutoPWN-Suite.git
cd AutoPWN-Suite
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .                    # or: pip install -r requirements.txt && python autopwn.py
```

`requirements.txt` includes `sigstore`, the optional `update` extra, which a checkout run as `python autopwn.py`
needs to verify a release before `--apply-update` moves it; without it the update is refused. A checkout set up
with Poetry gets it with `poetry install --extras update`. Other installations update from PyPI or not at all, so
they do not need it.

## Docker

The fastest way to get the web UI running. Download the [docker-compose.yml](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/docker-compose.yml) file and run:

```bash
docker compose up -d
```

The web UI will be available at `http://localhost:8080`.

### Configuration

Edit `docker-compose.yml` to change host, port or data directory:

```yaml
environment:
  - AUTOPWN_DATA_DIR=/data        # Where settings/profiles/schedules are stored
  - AUTOPWN_WEB_HOST=127.0.0.1   # Listen address (loopback by default)
  - AUTOPWN_WEB_PORT=8080        # Listen port
```

> **Note:** Host networking (`network_mode: host`) is required for nmap to discover and scan devices on your local network. It is also why you can sign in over plain HTTP at `http://localhost:8080`: replacing it with a published port (`ports:` or `docker run -p 127.0.0.1:8080:8080`) makes the dashboard see the bridge gateway, which is not loopback, and refuse sign-in without HTTPS (see [Web dashboard](DASHBOARD.md)).

You can also run the CLI via Docker:
```bash
docker run -it --net=host gamehunterkaan/autopwn-suite -t 192.168.1.0/24 -y
```

## Where your data lives

The dashboard account, settings, profiles, schedules and the local CVE database are stored
in a per-user directory (`~/.local/share/autopwn-suite`, `%LOCALAPPDATA%\autopwn-suite` or
`~/Library/Application Support/autopwn-suite`), or in `AUTOPWN_DATA_DIR` when set.
Uninstalling never removes it, because it holds your administrator password hash and
plaintext integration settings: delete the directory yourself when you no longer want them.
Scan outputs, downloaded exploits, `api.txt` and configuration files stay in the directory
you run the command from.

## Credential files

NVD API keys, SMTP passwords, webhook URLs and the webhook signing secret can be kept in their own files instead of command-line arguments,
configuration or the dashboard settings file. Point the matching variable at a one-line, owner-readable file
(Docker and Kubernetes secrets work directly): `AUTOPWN_NIST_API_KEY_FILE`, `AUTOPWN_SMTP_PASSWORD_FILE`,
`AUTOPWN_WEBHOOK_URL_FILE` and `AUTOPWN_WEBHOOK_SECRET_FILE` (dashboard only). Files are re-read when used, so a credential can be replaced without restarting or
editing configuration; values from files are never written to the dashboard settings.

## Google Cloud Shell

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/GamehunterKaan/AutoPWN-Suite.git)

## Daemon

```console
autopwn-suite --daemon-install
```

Run it as root on Linux with systemd from a root-owned installation of AutoPWN Suite: `sudo bash install.sh` or a
standalone binary kept in a root-owned directory. The service runs as root, so it refuses an installation
that another user can modify (a pipx or `uv tool` environment or a virtual environment in a home directory) and a
source checkout started with `python autopwn.py`, which the service could not import. It checks this before asking any question.
The scan interval has to be at least 1 second, and a host file is stored with its absolute path and has to contain at least one target unless a target is set. Each scan saves its own report in the output folder, named after the date, the time and the target. Old reports are not deleted, so remove them yourself when a short interval would fill the disk.
The systemd service starts that same installation, and the generated configuration is kept in
`/opt/autopwn-suite/autopwn-daemon.conf` (mode `0600` from the moment it is created, never copied and tightened afterwards, as it can hold the SMTP password, NVD key or webhook URL).
To keep those out of it, answer `file:PATH` (for example `file:/root/autopwn-smtp`) when it asks for one: the configuration then names that one-line file, which the service reads when it starts ([SECRETS.md](SECRETS.md)).
Running `--daemon-install` again rewrites the service and restarts it, so a new configuration or a newer
installation takes effect. A daemon installed by release 2.6 or earlier keeps running
its old copy of the source until you do (`install.sh` warns when it finds
one).

```console
sudo autopwn-suite --daemon-uninstall
```

stops and disables the service and deletes its unit file and `/opt/autopwn-suite/autopwn-daemon.conf`. The program,
`/var/log/autopwn-daemon.log` and the other files in `/opt/autopwn-suite` stay; remove the program with
`sudo bash uninstall.sh`, `pipx uninstall autopwn-suite` or by deleting the binary.
