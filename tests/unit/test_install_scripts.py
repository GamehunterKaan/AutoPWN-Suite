# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""install.sh / uninstall.sh path variables and repeatable-build policy checks."""

import fnmatch
import importlib.util
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
posix_only = pytest.mark.skipif(
    sys.platform == "win32" or BASH is None or shutil.which("tar") is None,
    reason="install scripts need a POSIX bash and tar",
)

# A stand-in interpreter: `python -m venv DIR` creates a fake virtualenv whose
# activate script defines deactivate() and whose pip only records its arguments,
# so the test never touches the network or the real system. The two `-c` checks
# install.sh makes before it touches anything pass unless FAKE_OLD_PYTHON or
# FAKE_NO_ENSUREPIP is set; the fake pip fails when FAKE_PIP_FAILS is set and, when
# FAKE_PIP_HANGS names a file, creates it and waits to be killed.
FAKE_PYTHON = """#!/usr/bin/env bash
set -e
if [ "$1" = "-c" ]; then
    case "$2" in
        *version_info*) exit "${FAKE_OLD_PYTHON:-0}" ;;
        *ensurepip*) exit "${FAKE_NO_ENSUREPIP:-0}" ;;
    esac
fi
[ "$1" = "-m" ] && [ "$2" = "venv" ] || { echo "unexpected: $*" >&2; exit 1; }
venv="$3"
mkdir -p "$venv/bin"
printf '%s\\n' 'export PATH="'"$venv"'/bin:$PATH"' 'deactivate() { :; }' > "$venv/bin/activate"
printf '%s\\n' '#!/usr/bin/env bash' 'echo "$*" >> "$PIP_LOG"' \\
    '[ -z "${FAKE_PIP_HANGS:-}" ] || { touch "$FAKE_PIP_HANGS"; sleep 60; }' '[ -z "${FAKE_PIP_FAILS:-}" ]' > "$venv/bin/pip"
printf '%s\\n' '#!/usr/bin/env bash' 'exit 0' > "$venv/bin/python"
printf '%s\\n' '#!/usr/bin/env bash' 'exit 0' > "$venv/bin/autopwn-suite"
chmod +x "$venv/bin/pip" "$venv/bin/python" "$venv/bin/autopwn-suite"
"""


@pytest.fixture
def source_tree(tmp_path):
    repo = tmp_path / "repo"
    (repo / "autopwn_suite").mkdir(parents=True)
    (repo / ".git").mkdir()
    (repo / ".venv").mkdir()
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".venv" / "marker").write_text("do not copy\n")
    (repo / "autopwn_suite" / "tool.py").write_text("print('tool')\n")
    (repo / "packaging").mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", "api.py", "packaging/requirements-install.txt"):
        (repo / name).write_text(f"{name}\n")
    (repo / "autopwn.py").write_text("print('autopwn')\n")
    (repo / "requirements.txt").write_text("requests\n")
    (repo / "requirements-locked.txt").write_text("requests==1.0 --hash=sha256:00\n")
    for script in ("install.sh", "uninstall.sh"):
        # Normalize line endings: Windows checkouts may use CRLF.
        text = (ROOT / script).read_bytes().replace(b"\r\n", b"\n")
        (repo / script).write_bytes(text)
    fake = tmp_path / "fake-python"
    fake.write_text(FAKE_PYTHON)
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return repo


def run_script(repo, script, env_overrides, expect=0, cwd=None):
    env = {k: v for k, v in os.environ.items() if k not in {"PREFIX", "BINDIR", "APPDIR", "DESTDIR", "PYTHON", "SYSTEMDDIR"}}
    env.update(env_overrides)
    result = subprocess.run(
        [BASH, str(repo / script)], env=env, capture_output=True, text=True, timeout=120, cwd=cwd)
    assert result.returncode == expect, result.stdout + result.stderr
    return result


running_as_root = hasattr(os, "geteuid") and os.geteuid() == 0
as_normal_user = pytest.mark.skipif(running_as_root, reason="root can write everywhere and never needs sudo")


def fake_tools(tmp_path, root=False):
    """A directory to put first on PATH and the log its tools append to ($TOOL_LOG). `sudo` records its
    command line and runs nothing. With `root`, `id` reports uid 0, `chown` only records and `chmod` records
    before it runs, so the root branches of install.sh can be exercised without being root."""
    tools = tmp_path / "fake-tools"
    tools.mkdir()
    scripts = {"sudo": 'echo "sudo $*" >> "$TOOL_LOG"\n'}
    if root:
        scripts["id"] = (
            f'case "$1" in -u) echo 0;; -un|-gn) echo root;; *) exec {shutil.which("id")} "$@";; esac\n')
        scripts["chown"] = 'echo "chown $*" >> "$TOOL_LOG"\n'
        # chmod also runs for the fake virtualenv (+x on its scripts), so it records and then does the real thing.
        scripts["chmod"] = f'echo "chmod $*" >> "$TOOL_LOG"\nexec {shutil.which("chmod")} "$@"\n'
    for name, body in scripts.items():
        (tools / name).write_text("#!/usr/bin/env bash\n" + body)
        (tools / name).chmod(0o755)
    return tools, tmp_path / "tool.log"


@posix_only
def test_scripts_are_valid_bash():
    for script in ("install.sh", "uninstall.sh"):
        text = (ROOT / script).read_bytes().replace(b"\r\n", b"\n")
        result = subprocess.run([BASH, "-n"], input=text, capture_output=True, timeout=60)
        assert result.returncode == 0, result.stderr.decode()


@posix_only
def test_destdir_stages_the_source_and_links_to_the_final_path(source_tree, tmp_path):
    stage = tmp_path / "stage"
    result = run_script(source_tree, "install.sh", {"DESTDIR": str(stage), "PREFIX": "/usr"})

    app = stage / "usr/lib/autopwn-suite"
    command_link = stage / "usr/bin/autopwn-suite"
    assert (app / "src/autopwn.py").is_file()
    assert (app / "src/autopwn_suite/tool.py").is_file()
    assert not (app / "src/.git").exists() and not (app / "src/.venv").exists()
    assert command_link.is_symlink()
    assert os.readlink(command_link) == "/usr/lib/autopwn-suite/.venv/bin/autopwn-suite"
    # No venv is created inside DESTDIR; the operator is told how to make it.
    assert "python3 -m venv /usr/lib/autopwn-suite/.venv" in result.stdout
    assert ("pip install --require-hashes --only-binary=:all: -r /usr/lib/autopwn-suite/src/requirements-locked.txt"
            in result.stdout)
    assert "pip install --no-deps WHEEL_DIR/*.whl" in result.stdout
    # Nothing escaped the staging directory.
    written = {p.relative_to(stage).parts[0] for p in stage.iterdir()}
    assert written == {"usr"}


@posix_only
@pytest.mark.parametrize("destdir", ["pkgroot", "debian/tmp"])
def test_destdir_inside_the_checkout_is_not_copied_into_itself(source_tree, destdir):
    # The documented `DESTDIR="$PWD/pkgroot"` and Debian's debian/tmp both sit inside the source tree.
    stage = source_tree / destdir
    for _ in range(2):  # the second run stages over the first
        run_script(source_tree, "install.sh", {"DESTDIR": str(stage), "PREFIX": "/usr"}, cwd=source_tree)
    staged = stage / "usr/lib/autopwn-suite/src"
    assert (staged / "autopwn.py").is_file() and (staged / "autopwn_suite/tool.py").is_file()
    assert not (staged / destdir).exists()
    assert os.readlink(stage / "usr/bin/autopwn-suite") == "/usr/lib/autopwn-suite/.venv/bin/autopwn-suite"


@posix_only
def test_a_staged_install_leaves_out_what_scanning_left_in_the_checkout(source_tree, tmp_path):
    # AUTOPWN-SA-2026-029: the API key, reports and configurations went into the package.
    private = ["api.txt", "hosts.txt", "autopwn.html", "office.conf", "autopwn-daemon.conf", "outputs/scan.html", "exploits/1.py",
               "autopwn_suite/web_ui_settings.json", "autopwn_suite/web_ui_auth.json.bak", "autopwn_suite/.web_ui_auth.json.x.tmp",
               "autopwn_suite/vulnerabilities.sqlite3", "autopwn_suite/outputs/scan.html", "autopwn_suite/api.txt",
               "autopwn_suite/hosts.txt", "autopwn_suite/autopwn.log", "autopwn_suite/office.conf"]
    for name in private:
        (source_tree / name).parent.mkdir(exist_ok=True)
        (source_tree / name).write_text("private\n")
    (source_tree / "autopwn_suite/data").mkdir()
    (source_tree / "autopwn_suite/data/user_agents.json").write_text("[]\n")
    (source_tree / "other-requirements.txt").write_text("requests==1.0 --hash=sha256:00\n")
    stage = tmp_path / "stage"
    run_script(source_tree, "install.sh", {"DESTDIR": str(stage), "REQUIREMENTS_FILE": "other-requirements.txt"})
    staged = stage / "opt/autopwn-suite/src"
    assert sorted(path.relative_to(staged).as_posix() for path in staged.rglob("*") if path.is_file()) == [
        "LICENSE", "NOTICE", "README.md", "api.py", "autopwn.py", "autopwn_suite/data/user_agents.json", "autopwn_suite/tool.py",
        "other-requirements.txt", "packaging/requirements-install.txt", "pyproject.toml"]


@pytest.mark.skipif(shutil.which("git") is None or not (ROOT / ".git").exists(), reason="needs a git checkout")
def test_a_staged_install_leaves_out_no_tracked_package_file():
    script = (ROOT / "install.sh").read_text(encoding="utf-8")
    patterns = [name.strip("'") for name in re.search(r"for name in (__pycache__ .*?); do", script, re.S)[1].replace("\\\n", " ").split()]
    tracked = subprocess.run(["git", "ls-files", "autopwn_suite"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    assert len(patterns) == 14 and len(tracked) > 60
    left_out = []
    for path in tracked:
        parts = path.split("/")
        tails = ["/".join(parts[start:end]) for start in range(len(parts)) for end in range(start + 1, len(parts) + 1)]
        if any(fnmatch.fnmatchcase(tail, pattern) for tail in tails for pattern in patterns):  # tar's * matches a / too
            left_out.append(path)
    assert left_out == []


@posix_only
def test_default_layout_is_unchanged_under_destdir(source_tree, tmp_path):
    stage = tmp_path / "stage"
    run_script(source_tree, "install.sh", {"DESTDIR": str(stage)})
    assert (stage / "opt/autopwn-suite/src/autopwn.py").is_file()
    command_link = stage / "usr/local/bin/autopwn-suite"
    assert os.readlink(command_link) == "/opt/autopwn-suite/.venv/bin/autopwn-suite"


@posix_only
def test_bindir_and_appdir_override_prefix(source_tree, tmp_path):
    stage = tmp_path / "stage"
    run_script(
        source_tree, "install.sh",
        {"DESTDIR": str(stage), "PREFIX": "/usr", "BINDIR": "/usr/sbin", "APPDIR": "/srv/ap//"})
    assert (stage / "srv/ap/src/autopwn.py").is_file()
    assert os.readlink(stage / "usr/sbin/autopwn-suite") == "/srv/ap/.venv/bin/autopwn-suite"


@posix_only
def test_relative_destdir_is_made_absolute(source_tree, tmp_path):
    run_script(source_tree, "install.sh", {"DESTDIR": "relative-stage"}, cwd=tmp_path)
    assert (tmp_path / "relative-stage/opt/autopwn-suite/src/autopwn.py").is_file()


@posix_only
def test_non_staged_install_creates_venv_without_sudo(source_tree, tmp_path):
    fake_bin = tmp_path / "no-sudo"
    fake_bin.mkdir()
    sudo = fake_bin / "sudo"
    sudo.write_text("#!/usr/bin/env bash\necho sudo-was-called >&2\nexit 99\n")
    sudo.chmod(0o755)
    pip_log = tmp_path / "pip.log"
    app, bindir = tmp_path / "live/app", tmp_path / "live/bin"
    # An earlier release left a wrapper script here and the daemon keeps its configuration in the app directory.
    bindir.mkdir(parents=True)
    (bindir / "autopwn-suite").write_text("#!/usr/bin/env bash\n")
    app.mkdir(parents=True)
    (app / "autopwn-daemon.conf").write_text("[DAEMON]\n")
    env = {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(tmp_path / "no-systemd"),
        "PYTHON": str(tmp_path / "fake-python"), "PIP_LOG": str(pip_log),
        "REQUIREMENTS_FILE": "requirements-locked.txt",
        "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
    }
    result = run_script(source_tree, "install.sh", env)
    assert "sudo-was-called" not in result.stderr
    assert (app / ".venv/bin/python").is_file()
    assert (bindir / "autopwn-suite").is_symlink()
    assert os.readlink(bindir / "autopwn-suite") == f"{app}/.venv/bin/autopwn-suite"
    # Installed from the checkout itself: no second copy of the source tree.
    assert not (app / "autopwn.py").exists() and not (app / "src").exists()
    assert (app / "autopwn-daemon.conf").read_text() == "[DAEMON]\n"
    log = pip_log.read_text()
    assert f"install --require-hashes --only-binary=:all: -r {source_tree}/requirements-locked.txt" in log
    assert "wheel --no-deps --no-build-isolation --wheel-dir" in log and log.rstrip().endswith(".whl")

    result = run_script(source_tree, "uninstall.sh", {"APPDIR": str(app), "BINDIR": str(bindir),
                                                      "PATH": env["PATH"]})
    assert not (app / ".venv").exists() and not os.path.lexists(bindir / "autopwn-suite")
    # The daemon configuration can hold secrets, so it is removed too (#190).
    assert not (app / "autopwn-daemon.conf").exists()


@posix_only
def test_default_install_downloads_only_hash_pinned_packages(source_tree, tmp_path):
    """By default the dependencies come from requirements-locked.txt, which leaves out sigstore (the `update` extra
    only a checkout uses), and the build backend from packaging/requirements-install.txt, both with
    --require-hashes; the package is built from the checkout and installed from that wheel without dependencies."""
    app, bindir, pip_log = tmp_path / "live/app", tmp_path / "live/bin", tmp_path / "pip.log"
    env = {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(tmp_path / "no-systemd"),
        "PYTHON": str(tmp_path / "fake-python"), "PIP_LOG": str(pip_log),
    }
    run_script(source_tree, "install.sh", env)

    log = pip_log.read_text().splitlines()
    assert log[:3] == [
        f"install --require-hashes --only-binary=:all: -r {source_tree}/requirements-locked.txt",
        f"install --require-hashes --only-binary=:all: -r {source_tree}/packaging/requirements-install.txt",
        f"wheel --no-deps --no-build-isolation --wheel-dir {log[2].split()[-2]} {source_tree}",
    ]
    assert log[3] == "install --no-deps ./*.whl" and len(log) == 4


@posix_only
def test_missing_requirements_file_is_refused_before_anything_changes(source_tree, tmp_path):
    app, bindir, env = working_install(tmp_path)
    result = run_script(source_tree, "install.sh", {**env, "REQUIREMENTS_FILE": "missing.txt"}, expect=2)
    assert "REQUIREMENTS_FILE missing.txt is not a file" in result.stderr
    assert not (tmp_path / "pip.log").exists()
    assert_working_install_untouched(app, bindir)


def working_install(tmp_path):
    """An existing install: a venv holding the command and a link to it, as install.sh leaves them."""
    app, bindir = tmp_path / "live/app", tmp_path / "live/bin"
    command = app / ".venv/bin/autopwn-suite"
    command.parent.mkdir(parents=True)
    command.write_text("#!/usr/bin/env bash\necho old\n")
    command.chmod(0o755)
    (app / ".venv/marker").write_text("working\n")
    bindir.mkdir(parents=True)
    (bindir / "autopwn-suite").symlink_to(command)
    env = {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(tmp_path / "no-systemd"),
        "PYTHON": str(tmp_path / "fake-python"), "PIP_LOG": str(tmp_path / "pip.log"),
    }
    return app, bindir, env


def assert_working_install_untouched(app, bindir):
    assert (app / ".venv/marker").read_text() == "working\n"
    assert (bindir / "autopwn-suite").resolve() == (app / ".venv/bin/autopwn-suite").resolve()
    assert os.access(bindir / "autopwn-suite", os.X_OK)  # not a dangling link
    assert sorted(path.name for path in app.iterdir()) == [".venv"]
    assert sorted(path.name for path in (app / ".venv").iterdir()) == ["bin", "marker"]


@posix_only
@pytest.mark.parametrize("failure, message", [
    ({"FAKE_OLD_PYTHON": "1"}, "3.11.5"),
    ({"FAKE_NO_ENSUREPIP": "1"}, "python3-venv"),
    ({"FAKE_PIP_FAILS": "1"}, "restoring the previous virtual environment"),
], ids=["python-too-old", "no-venv-support", "pip-fails"])
def test_failed_upgrade_leaves_the_working_install(source_tree, tmp_path, failure, message):
    app, bindir, env = working_install(tmp_path)
    result = run_script(source_tree, "install.sh", {**env, **failure}, expect=1)
    assert message in result.stderr
    assert_working_install_untouched(app, bindir)


@posix_only
def test_killed_upgrade_leaves_the_working_install(source_tree, tmp_path):
    app, bindir, env = working_install(tmp_path)
    started = tmp_path / "pip-started"
    process = subprocess.Popen(
        [BASH, str(source_tree / "install.sh")], env={**os.environ, **env, "FAKE_PIP_HANGS": str(started)},
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        deadline = time.monotonic() + 60
        while not started.exists():
            assert process.poll() is None and time.monotonic() < deadline, "install.sh ended before pip ran"
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGTERM)  # the script and the pip it is waiting for
        _, stderr = process.communicate(timeout=60)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
    assert "restoring the previous virtual environment" in stderr
    assert_working_install_untouched(app, bindir)


@posix_only
def test_upgrade_replaces_the_environment_and_removes_the_old_one(source_tree, tmp_path):
    app, bindir, env = working_install(tmp_path)
    result = run_script(source_tree, "install.sh", env)
    assert "Installation complete!" in result.stdout
    assert (app / ".venv/bin/python").is_file() and not (app / ".venv/marker").exists()
    assert sorted(path.name for path in app.iterdir()) == [".venv"]  # nothing set aside is left behind
    assert os.readlink(bindir / "autopwn-suite") == f"{app}/.venv/bin/autopwn-suite"


@posix_only
def test_environment_left_by_a_killed_upgrade_is_never_overwritten(source_tree, tmp_path):
    app, bindir, env = working_install(tmp_path)
    # A run that was killed mid-build left the working environment set aside and a half-built one in its place.
    (app / ".venv").rename(app / ".venv.old")
    (app / ".venv").mkdir()
    (app / ".venv/marker").write_text("half-built\n")
    result = run_script(source_tree, "install.sh", env, expect=1)
    assert ".venv.old" in result.stderr
    assert (app / ".venv.old/marker").read_text() == "working\n"
    assert (app / ".venv/marker").read_text() == "half-built\n"


@posix_only
@as_normal_user
def test_rerun_as_a_normal_user_uses_sudo_for_a_command_link_in_a_protected_directory(source_tree, tmp_path):
    # The link resolves to the user's own virtualenv, which is writable, but replacing the link needs its directory.
    app, bindir, env = working_install(tmp_path)
    tools, log = fake_tools(tmp_path)
    bindir.chmod(0o555)  # the directory belongs to someone else
    try:
        run_script(source_tree, "install.sh", {**env, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "TOOL_LOG": str(log)})
    finally:
        bindir.chmod(0o755)
    assert any(line.startswith("sudo ln -sfn") for line in log.read_text().splitlines())


@posix_only
def test_as_root_the_application_directory_is_handed_to_root(source_tree, tmp_path):
    # A directory that an earlier run as a normal user left stays theirs unless root takes it over,
    # and the daemon refuses an installation that another user owns.
    tools, log = fake_tools(tmp_path, root=True)
    app, bindir = tmp_path / "live/app", tmp_path / "live/bin"
    app.mkdir(parents=True)
    env = {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(tmp_path / "no-systemd"),
        "PYTHON": str(tmp_path / "fake-python"), "PIP_LOG": str(tmp_path / "pip.log"),
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "TOOL_LOG": str(log),
    }
    result = run_script(source_tree, "install.sh", env)
    calls = log.read_text().splitlines()
    assert f"chown root:root {app}" in calls and f"chmod go-w {app}" in calls
    assert not any(line.startswith("sudo") for line in calls)
    assert "Note: this installation belongs to" not in result.stdout


@posix_only
@as_normal_user
def test_install_as_a_normal_user_says_that_the_installation_is_not_owned_by_root(source_tree, tmp_path):
    result, _ = install_with_unit(source_tree, tmp_path, None)
    assert "Note: this installation belongs to" in result.stdout
    assert "'sudo autopwn-suite' runs files that account can" in result.stdout and "sudo bash install.sh" in result.stdout


@posix_only
@as_normal_user
@pytest.mark.parametrize("command", ["{app}/.venv/bin/python -m autopwn_suite", "/usr/local/bin/autopwn-binary"],
                         ids=["runs-this-installation", "reads-its-configuration-here"])
def test_a_normal_user_cannot_take_over_what_the_root_daemon_starts_from(source_tree, tmp_path, command):
    # AUTOPWN-SA-2026-027: the directory went to that user, and the root service went on running files from it.
    app, bindir, env = working_install(tmp_path)
    tools, log = fake_tools(tmp_path)
    unit = tmp_path / "systemd/autopwn-daemon.service"
    unit.parent.mkdir()
    unit.write_text(f"[Service]\nExecStart={command.format(app=app)} -c {app}/autopwn-daemon.conf\n")
    env = {**env, "SYSTEMDDIR": str(unit.parent), "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "TOOL_LOG": str(log)}
    for mode in (0o644, 0o000):  # a unit that this user cannot read is refused as well
        unit.chmod(mode)
        result = run_script(source_tree, "install.sh", env, expect=1)
        assert "sudo bash install.sh" in result.stderr and "Nothing was changed" in result.stderr
        assert not log.exists() and not (tmp_path / "pip.log").exists()
        assert_working_install_untouched(app, bindir)


@posix_only
def test_root_can_upgrade_the_installation_that_the_daemon_runs(source_tree, tmp_path):
    app, bindir, env = working_install(tmp_path)
    tools, log = fake_tools(tmp_path, root=True)
    unit = tmp_path / "systemd/autopwn-daemon.service"
    unit.parent.mkdir()
    unit.write_text(f"[Service]\nExecStart={app}/.venv/bin/python -m autopwn_suite\n")
    result = run_script(source_tree, "install.sh", {
        **env, "SYSTEMDDIR": str(unit.parent), "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "TOOL_LOG": str(log)})
    assert "Installation complete!" in result.stdout and f"chown root:root {app}" in log.read_text()


LEGACY_UNIT = """[Service]
WorkingDirectory=/opt/autopwn-suite
ExecStart=/opt/autopwn-suite/.venv/bin/python /opt/autopwn-suite/autopwn.py -c /opt/autopwn-suite/autopwn-daemon.conf
"""
CURRENT_UNIT = """[Service]
WorkingDirectory=/opt/autopwn-suite
ExecStart=/opt/autopwn-suite/.venv/bin/python -m autopwn_suite -c /opt/autopwn-suite/autopwn-daemon.conf
"""


def install_with_unit(source_tree, tmp_path, unit, **extra):
    """A non-staged install with a fake systemd directory, optionally holding a daemon unit."""
    systemd = tmp_path / "systemd"
    systemd.mkdir()
    if unit is not None:
        (systemd / "autopwn-daemon.service").write_text(unit)
    env = {
        "APPDIR": str(tmp_path / "live/app"), "BINDIR": str(tmp_path / "live/bin"),
        "PYTHON": str(tmp_path / "fake-python"), "PIP_LOG": str(tmp_path / "pip.log"),
        "SYSTEMDDIR": str(systemd),
    }
    env.update(extra)
    return run_script(source_tree, "install.sh", env), systemd / "autopwn-daemon.service"


@posix_only
def test_install_warns_when_a_daemon_from_an_earlier_release_still_runs_its_own_copy(source_tree, tmp_path):
    result, unit = install_with_unit(source_tree, tmp_path, LEGACY_UNIT)
    assert "WARNING:" in result.stdout and "autopwn.py" in result.stdout
    assert "sudo autopwn-suite --daemon-install" in result.stdout
    # --daemon-install restarts the service itself, so no separate restart step is asked for.
    assert "also restarts it" in result.stdout and "systemctl restart" not in result.stdout
    if os.geteuid() != 0:
        assert "sudo bash install.sh" in result.stdout
    # The installer only reports: the service file is never rewritten or restarted.
    assert unit.read_text() == LEGACY_UNIT


@posix_only
@pytest.mark.parametrize("unit", [CURRENT_UNIT, None], ids=["current-unit", "no-unit"])
def test_install_stays_quiet_when_the_daemon_is_current_or_absent(source_tree, tmp_path, unit):
    result, _ = install_with_unit(source_tree, tmp_path, unit)
    assert "WARNING" not in result.stdout + result.stderr
    assert "Installation complete!" in result.stdout


@posix_only
def test_staged_install_never_inspects_the_systemd_directory(source_tree, tmp_path):
    systemd = tmp_path / "systemd"
    systemd.mkdir()
    (systemd / "autopwn-daemon.service").write_text(LEGACY_UNIT)
    result = run_script(source_tree, "install.sh", {"DESTDIR": str(tmp_path / "stage"), "SYSTEMDDIR": str(systemd)})
    assert "WARNING" not in result.stdout + result.stderr


@posix_only
def test_uninstall_destdir_removes_only_staged_files(source_tree, tmp_path):
    stage = tmp_path / "stage"
    env = {"DESTDIR": str(stage), "PREFIX": "/usr"}
    run_script(source_tree, "install.sh", env)
    unit = stage / "etc/systemd/system/autopwn-daemon.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\n")
    keep = stage / "usr/bin/other-tool"
    keep.write_text("keep\n")

    result = run_script(source_tree, "uninstall.sh", env)
    assert "systemctl" not in result.stdout
    assert not (stage / "usr/lib/autopwn-suite").exists()
    assert not os.path.lexists(stage / "usr/bin/autopwn-suite")
    assert not unit.exists()
    assert keep.read_text() == "keep\n"


@posix_only
def test_uninstall_keeps_and_reports_user_data(source_tree, tmp_path):
    # Scan reports and other files the daemon or the user added under the
    # application directory are not created by install.sh, so uninstall must
    # keep them and print their paths instead of deleting them silently (#190).
    stage = tmp_path / "stage"
    env = {"DESTDIR": str(stage), "PREFIX": "/usr"}
    run_script(source_tree, "install.sh", env)
    app = stage / "usr/lib/autopwn-suite"
    report = app / "outputs" / "scan.html"
    report.parent.mkdir()
    report.write_text("<html>report</html>\n")
    api = app / "api.txt"
    api.write_text("secret\n")

    result = run_script(source_tree, "uninstall.sh", env)

    assert not (app / "src").exists()
    assert report.read_text() == "<html>report</html>\n"
    assert api.read_text() == "secret\n"
    assert str(app / "outputs") in result.stdout and str(api) in result.stdout
    assert not os.path.lexists(stage / "usr/bin/autopwn-suite")


@posix_only
def test_uninstall_removes_the_daemon_config_and_a_stale_venv(source_tree, tmp_path):
    # autopwn-daemon.conf can hold the SMTP password, NVD key or webhook URL, and
    # .venv.old is left by an interrupted install.sh upgrade; both belong to the
    # installation and must go away with it (#190).
    stage = tmp_path / "stage"
    env = {"DESTDIR": str(stage), "PREFIX": "/usr"}
    run_script(source_tree, "install.sh", env)
    app = stage / "usr/lib/autopwn-suite"
    (app / ".venv.old").mkdir()
    (app / ".venv.old" / "marker").write_text("stale\n")
    (app / "autopwn-daemon.conf").write_text("[DAEMON]\nsecret = 1\n")

    run_script(source_tree, "uninstall.sh", env)

    assert not (app / ".venv.old").exists()
    assert not (app / "autopwn-daemon.conf").exists()
    assert not app.exists()  # every file left belonged to the installation, so the directory goes too
    assert not os.path.lexists(stage / "usr/bin/autopwn-suite")


@posix_only
def test_uninstall_with_a_prefix_removes_the_daemon_config_from_its_fixed_place(source_tree, tmp_path):
    # AUTOPWN-SA-2026-028: --daemon-install always writes to /opt/autopwn-suite, which is not APPDIR here.
    stage = tmp_path / "stage"
    env = {"DESTDIR": str(stage), "PREFIX": "/usr"}
    run_script(source_tree, "install.sh", env)
    unit, home = stage / "etc/systemd/system/autopwn-daemon.service", stage / "opt/autopwn-suite"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\n")
    (home / "outputs").mkdir(parents=True)
    (home / "outputs/scan.html").write_text("report\n")
    (home / "autopwn-daemon.conf").write_text("email_password = secret\n")

    result = run_script(source_tree, "uninstall.sh", env)

    assert not unit.exists() and not (home / "autopwn-daemon.conf").exists()
    assert f"Removed {home}/autopwn-daemon.conf" in result.stdout
    assert (home / "outputs/scan.html").read_text() == "report\n"


@posix_only
def test_uninstall_lists_kept_files_when_appdir_is_a_symlink(source_tree, tmp_path):
    # The default application directory can be a symlink to another location
    # (e.g. /opt/autopwn-suite linked to a data disk). find must follow the link
    # so kept files such as api.txt are listed, instead of the script wrongly
    # reporting that it could not remove the directory (#190).
    real_app = tmp_path / "real-app"
    (real_app / ".venv").mkdir(parents=True)
    (real_app / ".venv" / "autopwn-suite").write_text("#!/usr/bin/env bash\necho old\n")
    (real_app / ".venv" / "autopwn-suite").chmod(0o755)
    api = real_app / "api.txt"
    api.write_text("secret\n")

    app = tmp_path / "app-link"
    app.symlink_to(real_app)

    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "autopwn-suite").symlink_to(real_app / ".venv" / "autopwn-suite")

    result = run_script(source_tree, "uninstall.sh", {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(tmp_path / "no-systemd"),
    })

    assert not (real_app / ".venv").exists()
    assert api.read_text() == "secret\n"
    assert str(app / "api.txt") in result.stdout
    assert "Could not remove" not in result.stdout
    assert not os.path.lexists(bindir / "autopwn-suite")


@posix_only
def test_uninstall_goes_on_when_systemctl_cannot_reload(source_tree, tmp_path):
    # In a container or chroot there is no running systemd, so every systemctl call fails.
    app, bindir, env = working_install(tmp_path)
    systemd = tmp_path / "systemd"
    systemd.mkdir()
    (systemd / "autopwn-daemon.service").write_text("[Unit]\n")
    tools = tmp_path / "fake-tools"
    tools.mkdir()
    (tools / "systemctl").write_text("#!/usr/bin/env bash\nexit 1\n")
    (tools / "systemctl").chmod(0o755)

    result = run_script(source_tree, "uninstall.sh", {
        "APPDIR": str(app), "BINDIR": str(bindir), "SYSTEMDDIR": str(systemd),
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"})

    assert "daemon-reload failed" in result.stderr
    assert not (systemd / "autopwn-daemon.service").exists()
    assert not app.exists() and not os.path.lexists(bindir / "autopwn-suite")


@posix_only
@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_unsafe_or_relative_paths_are_rejected(source_tree, tmp_path, script):
    run_script(source_tree, script, {"APPDIR": "/", "DESTDIR": str(tmp_path / "s")}, expect=2)
    run_script(source_tree, script, {"APPDIR": "relative/dir", "DESTDIR": str(tmp_path / "s")}, expect=2)
    run_script(source_tree, script, {"PREFIX": "usr", "DESTDIR": str(tmp_path / "s")}, expect=2)
    run_script(source_tree, script, {"SYSTEMDDIR": "relative/dir", "DESTDIR": str(tmp_path / "s")}, expect=2)


# ---------------------------------------------------------------- repeatable builds


def load_exporter():
    spec = importlib.util.spec_from_file_location(
        "export_locked_requirements", ROOT / "scripts/export_locked_requirements.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_locked_requirements_match_poetry_lock():
    exporter = load_exporter()
    committed = (ROOT / "requirements-locked.txt").read_bytes().decode().replace("\r\n", "\n")
    assert committed == exporter.render(ROOT / "poetry.lock"), (
        "requirements-locked.txt is stale; run python scripts/export_locked_requirements.py")


def test_locked_requirements_leave_out_packages_only_an_extra_needs(tmp_path):
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        '[[package]]\nname = "needed"\nversion = "1.0"\noptional = false\ngroups = ["main"]\n'
        'files = [{file = "needed-1.0-py3-none-any.whl", hash = "sha256:' + "a" * 64 + '"}]\n\n'
        '[[package]]\nname = "extra-only"\nversion = "2.0"\noptional = true\ngroups = ["main"]\n'
        'markers = "extra == \\"update\\""\n'
        'files = [{file = "extra_only-2.0-py3-none-any.whl", hash = "sha256:' + "b" * 64 + '"}]\n\n'
        '[metadata]\ncontent-hash = "0"\n',
        encoding="utf-8",
    )

    text = load_exporter().render(lock)

    assert "needed==1.0" in text and "extra-only" not in text and "b" * 64 not in text
    # and the committed file, which feeds the container and the binaries, holds none of the update extra
    committed = (ROOT / "requirements-locked.txt").read_text()
    for name in ("sigstore", "tuf", "pydantic", "dnspython"):
        assert not re.search(rf"^{name}==", committed, re.MULTILINE), name


def test_locked_requirements_are_fully_hash_pinned():
    text = (ROOT / "requirements-locked.txt").read_text()
    requirements = [line for line in text.splitlines() if re.match(r"^[A-Za-z0-9]", line)]
    assert requirements
    for line in requirements:
        assert re.match(r"^[A-Za-z0-9._-]+==[^\s=]+", line), line
    blocks = re.split(r"\n(?=[A-Za-z0-9])", text.split("\n", 4)[4])
    for block in blocks:
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block), block
    assert "pytest" not in text and "ruff" not in text  # runtime group only


def test_dockerfile_follows_repeatable_build_policy():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert re.search(r"^ARG BASE_IMAGE=\S+:\S+@sha256:[0-9a-f]{64}$", dockerfile, re.M)
    packages = re.search(r'^ARG ALPINE_PACKAGES="([^"]+)"$', dockerfile, re.M)[1].split()
    assert {"nmap", "nmap-scripts", "busybox"} <= {package.partition("=")[0] for package in packages}
    assert all(re.fullmatch(r"[a-z0-9_.+-]+=[0-9][0-9a-z._]*-r\d+", package) for package in packages)
    assert "apk add --no-cache ${ALPINE_PACKAGES};" in dockerfile and dockerfile.count("apk add") == 1
    assert "ARG SOURCE_DATE_EPOCH" in dockerfile
    assert "PYTHONDONTWRITEBYTECODE=1" in dockerfile
    assert "pip install --no-compile --require-hashes --only-binary=:all: -r requirements-locked.txt" in dockerfile
    assert not re.search(r"^FROM\s+python:3-slim", dockerfile, re.M)
    # The tracked ignore file must not exclude the hash-pinned requirements.
    assert "requirements-locked.txt" not in (ROOT / ".dockerignore").read_text()


def test_publish_workflow_passes_source_date_epoch():
    workflow = (ROOT / ".github/workflows/publish-docker.yml").read_text()
    assert "SOURCE_DATE_EPOCH=${{ needs.validate.outputs.source_date_epoch }}" in workflow
    assert "rewrite-timestamp=true" in workflow
