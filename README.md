# AutoPWN Suite

AutoPWN Suite scans hosts, networks and websites for known vulnerabilities, from the command line, a web dashboard or
Python.

[![tests](https://github.com/GamehunterKaan/AutoPWN-Suite/actions/workflows/poetry-tests.yml/badge.svg)](https://github.com/GamehunterKaan/AutoPWN-Suite/actions/workflows/poetry-tests.yml)
[![security policy](https://github.com/GamehunterKaan/AutoPWN-Suite/actions/workflows/security.yml/badge.svg)](https://github.com/GamehunterKaan/AutoPWN-Suite/actions/workflows/security.yml)
[![release](https://img.shields.io/github/v/release/GamehunterKaan/AutoPWN-Suite?color=3ba9ee&label=release)](https://github.com/GamehunterKaan/AutoPWN-Suite/releases)
[![license: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/LICENSE)
[![Python 3.11.5+](https://img.shields.io/badge/python-3.11.5%2B-3776AB.svg)](https://www.python.org)<br>
[![OpenSSF Best Practices Gold](https://www.bestpractices.dev/badge_static/gold)](https://www.bestpractices.dev/projects/15518)
[![OpenSSF Baseline 3](https://www.bestpractices.dev/badge_static/baseline-3)](https://www.bestpractices.dev/projects/15518/baseline-3)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/GamehunterKaan/AutoPWN-Suite/badge)](https://scorecard.dev/viewer/?uri=github.com/GamehunterKaan/AutoPWN-Suite)

<p align="center"><img src="https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/images/autopwn-suite-in-motion.webp" alt="A network rises as a city of 256 addresses and the hosts that answer light up; 87 known vulnerabilities of Apache httpd 2.4.49 lock into a wall; the dashboard fills in as it scans; the AutoPWN Suite logo closes the loop" width="960"></p>

<p align="center"><sub>The 3D view was made for this clip, with a sample network; the dashboard in it is the real one.</sub></p>

## Quick start

1. Install [Nmap](https://nmap.org/download.html) and, with Python 3.11.5 or newer, AutoPWN Suite:

   ```console
   pipx install autopwn-suite
   ```

2. Scan a host or network **that you are authorized to test**:

   ```console
   autopwn-suite -t <target ip address>
   ```

3. Or start the web dashboard and sign in as `admin` with the password that the terminal shows once, on the first launch:

   ```console
   autopwn-suite --web
   ```

`autopwn-suite -h` lists all options.

> **Before you use it:** AutoPWN Suite runs with your privileges and stores integration credentials in plaintext JSON.
> Scan only systems you are authorized to test, keep the dashboard off the public internet and behind HTTPS, and verify
> releases. The [security policy](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/SECURITY.md) has the deployment guidance.

## Features

**Scanning**

- Detects your network's IP range, the hosts on it, and their services, versions and operating systems
- Finds CVEs for the detected versions, online from the NVD or from a [local database](#offline-vulnerability-database)
- Downloads exploits related to the vulnerabilities it finds
- Checks websites for LFI, reflected XSS, SQL injection, exposed files, open redirects, and CORS, TLS, header and cookie
  problems ([what is checked](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/WEB_CHECKS.md))
- Evasion mode for stealthy scans and noise mode for creating traffic

**Reporting and automation**

- Reports as HTML, text, SVG, JSON or SARIF, and by email or webhook
- Periodic scans as a [systemd daemon](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#daemon), or on a schedule in the dashboard
- Configuration files, a [Python library](#python-library) and a [REST API](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INTERFACES.md#http-api)

**[Web dashboard](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/DASHBOARD.md)**

- Several scans at once, with live progress and terminal output
- Scan profiles, and web findings with evidence, proof-of-concept downloads and replay
- English and Turkish ([about the translation](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INTERNATIONALIZATION.md))

![Web UI Dashboard](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/images/screenshots/dashboard.png)

## How does it work?

AutoPWN Suite runs Nmap to find the services on a target and their versions. It looks each product up in the
[National Vulnerability Database](https://nvd.nist.gov/) and reports the CVEs whose applicability data covers the
detected release. These are possible vulnerabilities, not proof: a distribution package with a backported fix, for
example, is still reported. [Vulnerability data](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/VULNERABILITY_DATA.md) explains the matching and its limits.

## Installation

Network scans need [Nmap](https://nmap.org/download.html) on `PATH`; website-only dashboard scans do not.

| Method | Install |
| --- | --- |
| [pipx or uv](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#pipx-or-uv-recommended) (recommended) | `pipx install autopwn-suite` or `uv tool install autopwn-suite` |
| [Arch Linux](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#arch-linux-aur) | `paru -S python-autopwn-suite` |
| [Standalone binary](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#standalone-binary) | Download it from the [releases](https://github.com/GamehunterKaan/AutoPWN-Suite/releases); needs no Python |
| [Linux system-wide](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#linux-system-wide) | `sudo bash install.sh` in a clone |
| [Docker](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md#docker) | `docker compose up -d` with [docker-compose.yml](https://raw.githubusercontent.com/GamehunterKaan/AutoPWN-Suite/main/docker-compose.yml) |

[Installation](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md) has the details of each method, where your data is stored, and credential files.
Verify downloads as described in [Releasing](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/RELEASING.md#consumer-verification).

### From source

```bash
git clone https://github.com/GamehunterKaan/AutoPWN-Suite.git
cd AutoPWN-Suite
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .                    # or: pip install -r requirements.txt && python autopwn.py
```

A checkout set up with Poetry installs its dependencies with `poetry install --extras update`.

### Updating

`autopwn-suite --check-update` looks for a newer release and `autopwn-suite --apply-update` installs it the way you
installed AutoPWN Suite; the dashboard offers both in its settings. See [Updating](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/UPDATING.md).

## Usage

Running with root privileges (`sudo`) is recommended: Nmap needs them for SYN scans and OS detection.

```console
autopwn-suite -y                          # scan your network without questions
autopwn-suite -t <target ip address>      # scan one target
autopwn-suite -t 192.168.1.0/24 --exclude 192.168.1.1  # leave hosts out of a scan
autopwn-suite -s <0, 1, 2, 3, 4, 5>       # Nmap speed, 0 is the slowest
autopwn-suite -m <evade, noise, normal>   # scan mode
autopwn-suite --lang tr                   # Turkish output
sudo autopwn-suite --daemon-install       # scan periodically as a systemd service
```

The dashboard listens on `http://127.0.0.1:8080`; `--web-host` and `--web-port` change that. Listening beyond localhost
needs HTTPS for sign-in ([how to set it up](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/DASHBOARD.md)). `autopwn-suite --web-reset-account` restores the
`admin` account with a new password. All flags, environment variables and configuration keys are in
[Interfaces](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INTERFACES.md).

### Offline vulnerability database

A local copy of the NVD makes lookups faster and works without internet access:

```bash
autopwn-suite --update-vuln-db                      # download or update it
autopwn-suite --offline -t 192.168.1.0/24 -y        # contact nothing but the targets
```

See [Vulnerability data](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/VULNERABILITY_DATA.md#offline-vulnerability-database) for airgapped systems and automatic
updates.

### Python library

```python
from autopwn_suite import AutoScanner

scanner = AutoScanner()
json_results = scanner.scan("192.168.0.1")
scanner.save_to_file("autopwn.json")
```

## Documentation

| Topic | Pages |
| --- | --- |
| Using it | [Installation](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INSTALLATION.md), [updating](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/UPDATING.md), [dashboard](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/DASHBOARD.md), [web checks](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/WEB_CHECKS.md), [vulnerability data](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/VULNERABILITY_DATA.md), [interfaces](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INTERFACES.md) |
| Security | [Policy and reporting](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/SECURITY.md), [advisories](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/SECURITY_ADVISORIES.md), [threat model](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/THREAT_MODEL.md), [security checks](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/SECURITY_TESTING.md), [secret management](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/SECRETS.md), [release verification](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/RELEASING.md#consumer-verification) |
| Developing | [Contributing](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/.github/CONTRIBUTING.md), [building and testing](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/BUILDING.md), [architecture](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/ARCHITECTURE.md), [dependencies](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/DEPENDENCIES.md), [accessibility](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/ACCESSIBILITY.md), [internationalization](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/INTERNATIONALIZATION.md) |
| Project | [Changelog](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/CHANGELOG.md), [roadmap](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/ROADMAP.md), [support lifecycle](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/SUPPORT.md), [governance](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/GOVERNANCE.md), [continuity plan](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/CONTINUITY.md) |

## Contributing and support

Pull requests with suggested changes and fixes are welcome directly: you do not need to open an issue or ask first.
[Contributing](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/.github/CONTRIBUTING.md) says how to set up, test and sign off a change.

Having trouble? See [support](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/SUPPORT.md) or [create an issue](https://github.com/GamehunterKaan/AutoPWN-Suite/issues/new/choose).
Report vulnerabilities privately through the [security policy](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/SECURITY.md).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by
[SignPath Foundation](https://signpath.org/).

Stable releases are not signed yet: until SignPath makes the certificate available, only prerelease Windows binaries are
signed, with a test certificate that Windows does not trust. See
[how releases are built and signed](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/docs/RELEASING.md).

- Committers and reviewers: [members of the project](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/GOVERNANCE.md#members-with-sensitive-access)
- Approver: [Kaan Gültekin (@GamehunterKaan)](https://github.com/GamehunterKaan)

**Privacy:** AutoPWN Suite collects no telemetry and sends nothing to its authors. Besides your scan targets, it contacts
online services for the features you use, such as the NVD, Exploit-DB, GitHub, PyPI, Sigstore, and your email server or
webhook. The dashboard also checks GitHub for updates automatically unless you turn that off. Offline mode turns all of
these off.

## License

AutoPWN Suite is licensed under the [Apache License 2.0](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/LICENSE). See [NOTICE](https://github.com/GamehunterKaan/AutoPWN-Suite/blob/main/NOTICE) for attribution.
Third-party dependencies are covered by their own licenses. The tool is intended for authorized security testing only;
you are responsible for complying with all applicable laws.

## Thanks

Everyone who contributed to AutoPWN Suite.

<!-- contributors:start (generated by scripts/update_contributors.py) -->
<table>
  <tr>
    <td align="center" valign="top" width="16%"><a href="https://github.com/GamehunterKaan"><img src="https://avatars.githubusercontent.com/u/68380968?s=128" width="64" height="64" alt=""><br><sub><b>Kaan Gültekin</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/autosec-overflow"><img src="https://avatars.githubusercontent.com/u/343241230?s=128" width="64" height="64" alt=""><br><sub><b>autosec-overflow</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/iaacornus"><img src="https://avatars.githubusercontent.com/u/96870156?s=128" width="64" height="64" alt=""><br><sub><b>iaacornus</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/and910805"><img src="https://avatars.githubusercontent.com/u/83979247?s=128" width="64" height="64" alt=""><br><sub><b>Eric Chuang</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/xenogamer0"><img src="https://avatars.githubusercontent.com/u/131159111?s=128" width="64" height="64" alt=""><br><sub><b>xenogamer0</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/leo7martins"><img src="https://avatars.githubusercontent.com/u/219400372?s=128" width="64" height="64" alt=""><br><sub><b>leo7martins</b></sub></a></td>
  </tr>
  <tr>
    <td align="center" valign="top" width="16%"><a href="https://github.com/lidabin52-lgtm"><img src="https://avatars.githubusercontent.com/u/289894851?s=128" width="64" height="64" alt=""><br><sub><b>lidabin52-lgtm</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/mgkvibez"><img src="https://avatars.githubusercontent.com/u/198796435?s=128" width="64" height="64" alt=""><br><sub><b>Michael Oogwu</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/GuerinecheMI"><img src="https://avatars.githubusercontent.com/u/68944391?s=128" width="64" height="64" alt=""><br><sub><b>Mohamed Islem Guerineche</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/orshih6"><img src="https://avatars.githubusercontent.com/u/34618353?s=128" width="64" height="64" alt=""><br><sub><b>Бат-Орших</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/ZweeTy23"><img src="https://avatars.githubusercontent.com/u/181164443?s=128" width="64" height="64" alt=""><br><sub><b>JOSE ALBERTO DELGADO CRUZ</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/tlq5l"><img src="https://avatars.githubusercontent.com/u/186405119?s=128" width="64" height="64" alt=""><br><sub><b>tlq5l</b></sub></a></td>
  </tr>
  <tr>
    <td align="center" valign="top" width="16%"><a href="https://github.com/omerdeb"><img src="https://avatars.githubusercontent.com/u/347475106?s=128" width="64" height="64" alt=""><br><sub><b>omerdeb</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/codeyevsky"><img src="https://avatars.githubusercontent.com/u/175152758?s=128" width="64" height="64" alt=""><br><sub><b>codeyevsky</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/VamikaSinghal"><img src="https://avatars.githubusercontent.com/u/61896668?s=128" width="64" height="64" alt=""><br><sub><b>Vamika Singhal</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/evillogic"><img src="https://avatars.githubusercontent.com/u/12157279?s=128" width="64" height="64" alt=""><br><sub><b>evillogic</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/Goldloli"><img src="https://avatars.githubusercontent.com/u/39011904?s=128" width="64" height="64" alt=""><br><sub><b>小卡塔克</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/hexadi-dev"><img src="https://avatars.githubusercontent.com/u/241552646?s=128" width="64" height="64" alt=""><br><sub><b>Hex</b></sub></a></td>
  </tr>
  <tr>
    <td align="center" valign="top" width="16%"><a href="https://github.com/eric-glb"><img src="https://avatars.githubusercontent.com/u/89578893?s=128" width="64" height="64" alt=""><br><sub><b>Éric</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/qarademir"><img src="https://avatars.githubusercontent.com/u/261046371?s=128" width="64" height="64" alt=""><br><sub><b>Emirhan Demir</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/Supposeduck30"><img src="https://avatars.githubusercontent.com/u/173493181?s=128" width="64" height="64" alt=""><br><sub><b>Supposeduck30</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/mvanhorn"><img src="https://avatars.githubusercontent.com/u/455140?s=128" width="64" height="64" alt=""><br><sub><b>Matt Van Horn</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/TheVoidJulius"><img src="https://avatars.githubusercontent.com/u/216037370?s=128" width="64" height="64" alt=""><br><sub><b>Pushkar Panwar</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/Voyagerroc"><img src="https://avatars.githubusercontent.com/u/270737143?s=128" width="64" height="64" alt=""><br><sub><b>Erol Tasci</b></sub></a></td>
  </tr>
  <tr>
    <td align="center" valign="top" width="16%"><a href="https://github.com/dantebo3010"><img src="https://avatars.githubusercontent.com/u/307646199?s=128" width="64" height="64" alt=""><br><sub><b>dantebo3010</b></sub></a></td>
    <td align="center" valign="top" width="16%"><a href="https://github.com/llbbl"><img src="https://avatars.githubusercontent.com/u/19964?s=128" width="64" height="64" alt=""><br><sub><b>Logan Lindquist Land</b></sub></a></td>
  </tr>
</table>
<!-- contributors:end -->
