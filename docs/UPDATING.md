# Updating

```bash
python autopwn.py --check-update
python autopwn.py --check-update --update-channel commit --update-branch main

python autopwn.py --apply-update
python autopwn.py --apply-update --update-channel commit --update-branch main
```

`--check-update` asks GitHub for a newer AutoPWN Suite, prints the result, then exits.
`--apply-update` goes further and fast-forwards this git checkout to that newer release/commit,
then exits. Neither runs automatically during a scan — both are explicit, one-shot commands.

By default both compare against the repo's latest GitHub release tag (`--update-channel
release`, the default). Pass `--update-channel commit` to instead target the latest commit on
`--update-branch` (default `main`). Use `--update-repo OWNER/REPO` (or the `AUTOPWN_UPDATE_REPO`
environment variable) to point at a different fork. The repository must be written `OWNER/REPO` and the branch
must be a plain git branch name; anything else is refused. An explicit `--update-channel` is remembered in
`update_channel.txt` in the data directory. Both need internet access and refuse to run with `--offline`
(or `--vuln-source offline`).

`--apply-update` updates AutoPWN Suite the way it was installed:

| Installed with | `--apply-update` |
| --- | --- |
| A git clone, run as `python autopwn.py` | Fast-forwards the checkout, as described below. |
| pipx or uv | Runs `pipx upgrade autopwn-suite` or `uv tool upgrade autopwn-suite`. |
| pip in a virtual environment, or `install.sh` | Runs `python -m pip install --upgrade autopwn-suite==<release>` in that environment. An `install.sh` installation belongs to root, so run `sudo autopwn-suite --apply-update`. |
| The standalone binary | Refused: download the new binary from the [latest release](https://github.com/GamehunterKaan/AutoPWN-Suite/releases/latest) and verify it. |
| Docker | Refused: on the host, run `docker compose pull && docker compose up -d`. |

A pipx, uv or pip update installs the latest release from PyPI, wheels only, so no package's build code runs.
It trusts PyPI as the first installation did, follows only this repository's releases (`--update-repo` and
`AUTOPWN_UPDATE_REPO` apply to checkouts) and never moves back. On Windows, which locks the files of a running
program, it is refused and tells you the command to run after closing AutoPWN Suite: a package manager that
replaced the running `autopwn-suite.exe` would fail halfway and could leave the installation broken.
`--check-update` prints the same advice under an available update.

For a git checkout (a copy inside another git repository is refused), `--apply-update` needs a clean
working tree, and only fast-forwards — it refuses and leaves your checkout untouched if the
working tree has uncommitted changes or the local branch has diverged from the target (resolve
that manually, e.g. with `git rebase` or by committing/stashing first). On the release channel it first
verifies the release's signed `release-manifest.json` with Sigstore, which needs the `update` extra (see
[From source](INSTALLATION.md#from-source)), and refuses unless the manifest was signed by the release workflow of the
repository named by `--update-repo` and names the commit the tag points at. The commit channel verifies no
signature. Either way it trusts that repository, so keep the default unless you trust another. Restart
AutoPWN Suite after it reports success so the updated code takes effect. When nothing is newer it changes
nothing and reports `Already up to date`. It never moves a checkout back: a branch or detached HEAD that is
already ahead of the target stays where it is, and the commit channel reports such a checkout as up to date.
When an update changes `pyproject.toml`, `poetry.lock`, `requirements.txt` or `requirements-locked.txt`, it
also tells you to install the dependencies again, as [From source](INSTALLATION.md#from-source) describes, before
restarting.

The dashboard offers the same check and update under **Settings → AutoPWN Suite updates**. With
**Check for updates automatically** on (the default), it asks GitHub when a dashboard page opens and then at
most every 6 hours, never in offline mode; turn the switch off to check only when you click
**Check for updates**. When a newer version exists it shows an **Update** badge on the Settings tab. It
applies the update only when you click **Apply update** and confirm. Only the channel can be chosen there: the
repository is `AUTOPWN_UPDATE_REPO` (or the default), and the commit channel always follows `main`. Applying
updates a git checkout, or a pipx, uv or pip installation that the dashboard's account may change, except on
Windows; the dashboard never runs a package manager as root. For any other installation it shows the command
to run instead. Applying is refused while a scan, web verification or database download is running. While
an update is applied, and afterwards until you restart the dashboard, new scans, resumes and web verifications are
refused and scheduled scans wait for the restart: an interval schedule then runs at once, a daily or weekly one
only within an hour of its time (otherwise at its next time). The dashboard notices any change to its checkout, including
`--apply-update` or a `git pull` while it runs, because it compares the commit on disk with the one it
started from, and likewise a package update, by the installed version. Restart the dashboard, then reload the page.
