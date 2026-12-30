# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
from configparser import ConfigParser
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from platform import system

from rich.markup import escape

from autopwn_suite.banners import print_banner
from autopwn_suite.credential_files import CredentialFileError, read_credential_file
from autopwn_suite.i18n import resolve_language
from autopwn_suite.subprocess_env import child_environment
from autopwn_suite.utils import is_root, read_host_file

INSTALL_DIR = "/opt/autopwn-suite"
SERVICE_FILE = "/etc/systemd/system/autopwn-daemon.service"
LOG_FILE = "/var/log/autopwn-daemon.log"


def _get_menu_choice(console, prompt: str, options: dict, default: str = None) -> str:
    """
    Displays a menu of options, gets user input, and validates it.

    Args:
        console: The Rich console object.
        prompt: The question to ask the user.
        options: A dictionary where keys are choices (e.g., '1') and
                 values are descriptions (e.g., 'Email').
        default: The default choice key to return if the user enters nothing.

    Returns:
        The key of the chosen option.
    """
    while True:
        console.print(prompt)
        for key, value in options.items():
            console.print(_("  [cyan]{key}[/cyan]. {value}").format(key=key, value=value))
        choice = console.input(_("Enter your choice ({choices}): ").format(choices='-'.join(options.keys()))).strip()
        if default and choice == "":
            return default
        if choice.lower() in options:  # the keys are digits or lowercase words, and InitArgsConf lowercases the type too
            return choice.lower()
        console.print(_("[red]Invalid choice. Please enter one of {choices}.[/red]").format(choices=list(options.keys())))

def _get_validated_int(console, prompt: str, default: int = None, minimum: int = None, maximum: int = None) -> int:
    """Gets and validates an integer input from the user. The bounds are the ones InitArgsConf enforces
    when the daemon reads the file back: a value it rejects would make the service exit and restart forever."""
    while True:
        user_input = console.input(prompt)
        if user_input == "" and default is not None:
            return default
        try:
            value = int(user_input)
        except ValueError:
            console.print(_("[red]Invalid input. Please enter a whole number.[/red]"))
            continue
        if (minimum is None or value >= minimum) and (maximum is None or value <= maximum):
            return value
        if minimum is not None and maximum is not None:
            message = _("[red]Out of range. Please enter a whole number that is at least {minimum} and at most {maximum}.[/red]")
        elif minimum is not None:
            message = _("[red]Out of range. Please enter a whole number that is at least {minimum}.[/red]")
        else:
            message = _("[red]Out of range. Please enter a whole number that is at most {maximum}.[/red]")
        console.print(message.format(minimum=minimum, maximum=maximum))

def _get_validated_email(console, prompt: str, allow_empty: bool = False) -> str:
    """Gets and validates an email address from the user."""
    # A simple regex for email validation
    email_regex = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    while True:
        email = console.input(prompt)
        if allow_empty and email == "":
            return ""
        if email and re.match(email_regex, email):
            return email
        console.print(_("[red]Invalid email format. Please enter a valid email address.[/red]"))

def _get_non_empty_input(console, prompt: str) -> str:
    """Gets a non-empty string input from the user."""
    while True:
        user_input = console.input(prompt).strip()
        if user_input:
            return user_input
        console.print(_("[red]This field cannot be empty.[/red]"))

def _get_secret(console, prompt: str, allow_empty: bool = False) -> tuple:
    """Gets a secret, or with "file:" the credential file that holds it, as (option suffix, value). The file is read
    here once, because the loader exits on one it cannot use, and the service would then restart forever. The path is
    stored absolute, because the service runs in the install directory."""
    while True:
        answer = (console.input if allow_empty else partial(_get_non_empty_input, console))(prompt)
        if not answer.strip().lower().startswith("file:"):
            return "", answer
        path = Path(answer.strip()[len("file:"):].strip()).absolute()
        try:
            read_credential_file(path)
            return "_file", str(path)
        except CredentialFileError as error:
            console.print(f"[red]{escape(str(error))}[/red]")

def _get_host_file(console, target: str, daemon: bool) -> str:
    """Gets the host file. The service runs in the install directory and not where the wizard runs, so its
    configuration needs an absolute path. Without a target, a file that is missing, cannot be read or has no targets
    would make it exit and restart forever."""
    while True:
        host_file = console.input(_("Enter [cyan]host file[/cyan] (Leave empty for none - ignored when a target is set): ")).strip()
        if host_file == "" or not daemon:
            return host_file
        path = Path(host_file).absolute()
        if target:  # the scan does not read the file
            return str(path)
        try:
            if not path.is_file():
                problem = _("[red]Host file '{path}' does not exist or is not a file.[/red]")
            elif read_host_file(path):
                return str(path)
            else:
                problem = _("[red]Host file '{path}' contains no targets.[/red]")
        except (OSError, UnicodeError):  # for example a name that is too long, no permission, or not UTF-8
            problem = _("[red]Host file '{path}' cannot be read.[/red]")
        console.print(problem.format(path=escape(str(path))))

@contextmanager
def _private_file(path, **options):
    """Create `path` for its owner only: it can hold an SMTP password, an NVD key and a webhook URL. The content
    goes into a new temporary file beside it (O_EXCL, mode 0600: the mode applies when the file is created, so
    no other user can open it, not even briefly), and that file replaces `path` in one step. Nothing is ever
    written into an existing file, so a file that was group or world readable, or a symlink, does not decide
    who can read the new content, and a failure leaves neither a partial file nor the temporary one behind.
    Windows has no POSIX modes and ignores the group and other bits."""
    path = Path(path)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, **options) as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_config(config, config_file):
    with _private_file(config_file, mode='w', encoding='utf-8') as configfile:
        config.write(configfile)

def CreateConfig(console, config_filename="", *, daemon=False):
    """Ask for the settings and write them to a configuration file. `daemon` is set when the service will read it."""
    console.print(_("Welcome to AutoPWN Suite Config Creator!"))

    if daemon:  # with 0 the service would scan once and exit, and systemd would start it again after 5 seconds
        scan_interval = _get_validated_int(console, _("Enter the scan interval in [cyan]seconds[/cyan]: "), minimum=1)
    else:
        scan_interval = _get_validated_int(console, _("Enter the scan interval in [cyan]seconds[/cyan] (Set to 0 for no interval - if not using as daemon): "), minimum=0)

    report_choice = _get_menu_choice(
        console,
        _("Would you like to enable email or webhook notifications?"),
        {"1": _("Email"), "2": _("Webhook"), "3": _("None")}
    )

    if report_choice == "1":
        report_method = 'email'
        report_email = _get_validated_email(console, _("Enter your [cyan]email address[/cyan]: "))
        password_suffix, report_email_password = _get_secret(console, _("Enter your [cyan]email password[/cyan], or file:PATH to read it from a credential file: "))
        report_email_to = _get_validated_email(console, _("Enter the email address to [cyan]send the report to[/cyan]: "))
        report_email_from = _get_validated_email(console, _("Enter the email address to [cyan]send from[/cyan] (leave empty to use login email): "), allow_empty=True)
        report_email_server = _get_non_empty_input(console, _("Enter the [cyan]email server[/cyan] to send the report from: "))
        report_email_server_port = _get_validated_int(console, _("Enter the [cyan]email port[/cyan] to send the report from: "), minimum=1, maximum=65535)
        console.print(_("[green]Email notifications enabled.[/green]"))
    elif report_choice == "2":
        report_method = 'webhook'
        webhook_suffix, report_webhook = _get_secret(console, _("Enter your [cyan]webhook URL[/cyan], or file:PATH to read it from a credential file: "))
        console.print(_("[green]Webhook notifications enabled.[/green]"))
    else: # choice == "3"
        report_method = 'none'
        console.print(_("[yellow]No notifications enabled.[/yellow]"))

    target = console.input(_("Enter your [cyan]target[/cyan] (Leave empty for auto detection): ")).strip()
    host_file = _get_host_file(console, target, daemon)

    if target == "" and host_file == "":
        skip_discovery = False
    else:
        skip_discovery_input = console.input(_("Would you like to [cyan]skip discovery[/cyan]? (y/n) "))
        skip_discovery = skip_discovery_input.lower() == "y"

    api_key_suffix, api_key = _get_secret(console, _("Enter [cyan]API key[/cyan], or file:PATH to read it from a credential file (Leave empty for none): "), allow_empty=True)
    nmap_flags = console.input(_("Enter [cyan]nmap flags[/cyan] (Leave empty for none): "))
    speed = _get_validated_int(console, _("Enter [cyan]speed[/cyan] (0-5, Leave empty for default): "), default=3, minimum=0, maximum=5)


    scan_type_choice = _get_menu_choice(
        console,
        _("Pick [cyan]scan type[/cyan] for host discovery (Leave empty for ARP): "),
        {"1": _("ARP"), "2": _("Ping")},
        default="1"
    )
    scan_type = "arp" if scan_type_choice == "1" else "ping"

    host_timeout = _get_validated_int(console, _("Enter [cyan]host timeout[/cyan] (Leave empty for default): "), default=240, minimum=0)

    scan_method_choice = _get_menu_choice(
        console,
        _("Enter [cyan]Scan Method[/cyan] (Leave empty for Normal): "),
        {"1": _("Normal"), "2": _("Evade")},
        default="1"
    )
    scan_method = "normal" if scan_method_choice == "1" else "evade"

    output_folder = console.input(_("Enter [cyan]output folder[/cyan] (Leave empty for default): "))
    if output_folder == "":
        output_folder = "outputs"
    output_type = _get_menu_choice(
        console,
        _("Enter [cyan]output type[/cyan] (Leave empty for html): "),
        {"html": _("HTML report"), "txt": _("Plain text"), "svg": _("SVG image"), "json": "JSON", "sarif": "SARIF"},
        default="html"
    )

    console.print(_("Creating config file..."))
    # InitArgsConf reads with interpolation disabled, so a '%' in a secret or URL must be written the same way.
    config = ConfigParser(interpolation=None)
    config['AUTOPWN'] = {
        'scan_interval': str(scan_interval),
        'target': target,
        'hostfile': host_file,
        f'apikey{api_key_suffix}': api_key,
        'scan_type': scan_type,
        'nmapflags': nmap_flags,
        'speed': str(speed),
        'auto': True,
        'skip_exploit_download': True,
        'mode': scan_method,
        'skip_discovery': str(skip_discovery),
        'output_folder': output_folder,
        'output_type': output_type,
        'host_timeout': str(host_timeout),
    }
    if report_method == 'email':
        config['REPORT'] = {
            'method': report_method,
            'email': report_email,
            f'email_password{password_suffix}': report_email_password,
            'email_to': report_email_to,
            'email_from': report_email_from or report_email,
            'email_server': report_email_server,
            'email_port': str(report_email_server_port)
        }
    elif report_method == 'webhook':
        config['REPORT'] = {
            'method': report_method,
            f'webhook{webhook_suffix}': report_webhook
        }


    if not config_filename:
        config_file = console.input(_("Enter [cyan]config file name[/cyan] (Leave empty for autopwn.conf): "))
        if config_file == "":
            config_file = "autopwn.conf"
    else:
        config_file = config_filename

    try:
        open(config_file, 'r', encoding='utf-8').close()
        overwrite_config = console.input(_("[yellow]Config file '{config_file}' already exists. Would you like to overwrite it?[/yellow] (y/n): ").format(config_file=config_file))
        if overwrite_config.lower() != 'y':
            console.print(_("[red]Config file '{config_file}' not overwritten.[/red]").format(config_file=config_file))
            return False
        else:
            _write_config(config, config_file)

    except FileNotFoundError:
        _write_config(config, config_file)


    console.print(_("[green]Config file '{config_file}' created successfully![/green]").format(config_file=config_file))
    return True

def _root_controlled(path, lstat=os.lstat):
    """True when `path` and every parent directory, also after resolving symlinks, belong to root and
    cannot be changed by group or others. The daemon runs as root, so anything it executes or reads
    as configuration must not be replaceable by an unprivileged user."""
    for candidate in {Path(path), Path(os.path.realpath(path))}:
        for part in (candidate, *candidate.parents):
            info = lstat(part)
            if info.st_uid != 0:
                return False
            # A symlink's own mode bits are meaningless (always rwxrwxrwx); its owner is what counts.
            if not stat.S_ISLNK(info.st_mode) and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
    return True


def _service_files_are_root_controlled(install_path):
    """Everything the root service would start or read: the interpreter or binary, the package, the config directory."""
    locations = [sys.executable, install_path]
    if not getattr(sys, "frozen", False):
        locations.append(Path(__file__).resolve().parents[1])
    return all(_root_controlled(location) for location in locations)


def _exec_start(install_path):
    """Command line systemd runs: the interpreter that installed the service, or the frozen binary itself."""
    command = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "autopwn_suite"]
    command += ["-c", str(install_path / "autopwn-daemon.conf")]
    return " ".join(shlex.quote(part) for part in command)


def _service_can_import_package(install_path):
    """The unit runs `python -m autopwn_suite` with the install directory as its working directory. A source
    checkout started with `python autopwn.py` finds the package next to the script, which the service does not,
    and the service would then restart every 5 seconds without ever scanning. The probe starts the interpreter
    the way the unit does: from the install directory and without the caller's PYTHON* variables."""
    if getattr(sys, "frozen", False):
        return True  # the unit runs the binary itself
    probe = "import importlib.util, sys; sys.exit(importlib.util.find_spec('autopwn_suite') is None)"
    try:
        result = subprocess.run([sys.executable, "-E", "-c", probe], cwd=install_path, timeout=60,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _check_installable(console, install_path):
    """Create the install directory and refuse, with the reason, an installation the root service must not
    use. InstallDaemon runs it before asking any question, so a refusal does not follow a whole wizard that
    leaves its secret-bearing configuration behind."""
    try:
        if not install_path.exists():
            console.print(_("Creating install directory: {path}").format(path=install_path))
        # 0755 less what the umask removes, never 0777: the root-ownership check below refuses a directory others can write.
        install_path.mkdir(mode=0o755, parents=True, exist_ok=True)
    except Exception as e:
        console.print(_("[red]Failed to create install directory {path}: {error}[/red]").format(path=install_path, error=e))
        return False

    if not _service_files_are_root_controlled(install_path):
        console.print(
            _("[red]Refusing to install the daemon: it runs as root, but the interpreter, the package or {install_path} can be modified by another user.[/red]").format(install_path=install_path)
        )
        console.print(_("[yellow]Install AutoPWN Suite as root (for example with 'sudo bash install.sh' or a "
                      "standalone binary kept in a root-owned directory) and run --daemon-install from that "
                      "installation.[/yellow]"))
        return False

    if not _service_can_import_package(install_path):
        console.print(
            _("[red]Refusing to install the daemon: the service would run '{command}' from {install_path}, but "
              "this interpreter cannot import autopwn_suite from there.[/red]").format(
                command=_exec_start(install_path), install_path=install_path)
        )
        console.print(_("[yellow]A source checkout started with 'python autopwn.py' is not enough. Install "
                      "AutoPWN Suite as root (for example with 'sudo bash install.sh' or a standalone binary "
                      "kept in a root-owned directory) and run --daemon-install from that installation.[/yellow]"))
        return False
    return True


def _install_config(src, dst):
    """Put the wizard's configuration at `dst` for root only, from its first byte: it is read into memory and
    written through `_private_file`, never copied with the process umask and tightened afterwards (the copy
    would be readable by others, and stay readable through an open descriptor, until the mode changed).

    `src` is the file the wizard has just written as this user, in a working directory that another account may
    be able to change. It is opened without following a symlink and has to be a regular file of this user, so a
    file that someone else put under that name in the meantime never becomes the root service's configuration."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(src, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or (hasattr(os, "geteuid") and info.st_uid != os.geteuid()):
            raise PermissionError("it is not a regular file that belongs to the installing user")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            data = source.read()
    finally:
        os.close(descriptor)
    with _private_file(dst, mode="wb") as output:
        output.write(data)


def CopyFiles(console):
    DAEMON_INSTALL_PATH = Path(INSTALL_DIR)
    SERVICE_PATH = Path(SERVICE_FILE)
    LOG_PATH = Path(LOG_FILE)

    if not _check_installable(console, DAEMON_INSTALL_PATH):
        return

    # The service runs the installed program; only the configuration written by CreateConfig is placed here.
    src = Path.cwd() / "autopwn-daemon.conf"
    dst = DAEMON_INSTALL_PATH / "autopwn-daemon.conf"
    try:
        if not src.exists():
            console.print(_("[red]Configuration file {src} does not exist.[/red]").format(src=src))
            return
        # The configuration can hold the SMTP password, NVD key and webhook URL; the unit runs as root, so only root reads it.
        if src.resolve() != dst.resolve():
            _install_config(src, dst)
        else:
            dst.chmod(0o600)  # it is already in place (the wizard ran here): the wizard created it owner-only
        console.print(_("[green]Configuration available at {dst}[/green]").format(dst=dst))
    except Exception as e:
        console.print(_("[red]Error copying {src} -> {dst}: {error}[/red]").format(src=src, dst=dst, error=e))
        return

    # Create log file
    try:
        if not LOG_PATH.exists():
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            LOG_PATH.touch(mode=0o600)
            console.print(_("[green]Created log file: {path}[/green]").format(path=LOG_PATH))
        # The log holds the scan output (hosts, ports, CVEs): root only, also a log that an earlier release created 0664.
        LOG_PATH.chmod(0o600)
    except Exception as e:
        console.print(_("[yellow]Warning: could not create log file {path}: {error}[/yellow]").format(path=LOG_PATH, error=e))

    # Write systemd service file — runs the installed program, restarts automatically
    service_content = f"""
[Unit]
Description=AutoPWN Suite Daemon
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory={DAEMON_INSTALL_PATH}
ExecStart={_exec_start(DAEMON_INSTALL_PATH)}
Restart=always
RestartSec=5
KillMode=control-group
LimitNOFILE=65536
StandardOutput=append:{LOG_PATH}
StandardError=append:{LOG_PATH}
Environment=PYTHONUNBUFFERED=1
Environment=AUTOPWN_LANG={resolve_language()}

[Install]
WantedBy=multi-user.target
"""

    try:
        console.print(_("Writing systemd service file to {path} ...").format(path=SERVICE_PATH))
        with open(SERVICE_PATH, "w", newline="\n") as fh:
            fh.write(service_content)
        console.print(_("[green]Service file written to {path}[/green]").format(path=SERVICE_PATH))
    except PermissionError:
        console.print(_("[red]Permission denied writing {path}. Run this script as root or use sudo.[/red]").format(path=SERVICE_PATH))
        console.print(_("[yellow]Here’s the unit content to save manually:[/yellow]"))
        console.print(service_content)
        return
    except OSError as e:  # no /etc/systemd/system, a read-only file system, a full disk
        console.print(_("[red]Could not write {path}: {error}[/red]").format(path=SERVICE_PATH, error=e))
        return

    # Reload, enable and (re)start the service. `enable --now` leaves a running service alone, so installing
    # again would keep the old program and configuration running; restart starts a stopped one as well.
    try:
        console.print(_("Reloading systemd daemon ..."))
        subprocess.check_call(["systemctl", "daemon-reload"], env=child_environment())
        console.print(_("Enabling and starting service ..."))
        subprocess.check_call(["systemctl", "enable", "autopwn-daemon.service"], env=child_environment())
        subprocess.check_call(["systemctl", "restart", "autopwn-daemon.service"], env=child_environment())
        console.print(_("[green]Service enabled and started successfully.[/green]"))
        console.print(_("[blue]Check status with: sudo systemctl status autopwn-daemon.service[/blue]"))
    except (OSError, subprocess.CalledProcessError) as e:  # OSError: systemctl is missing or cannot be started
        console.print(_("[red]Systemctl command failed: {error}[/red]").format(error=e))
        console.print(_("[yellow]You may need to run manually: sudo systemctl daemon-reload && sudo systemctl enable autopwn-daemon.service && sudo systemctl restart autopwn-daemon.service[/yellow]"))
        return

    console.print(_("[green]AutoPWN daemon installation complete.[/green]"))
    return True




def InstallDaemon(console) -> bool:
    """Install the service. False when it was refused or a step failed, so the command exits with status 1."""
    if not is_root() or not system().lower() == "linux":
        console.print(_("Daemon can only be installed on [cyan]Linux[/cyan] and as [cyan]root[/cyan]!"))
        return False
    print_banner(console)
    # Refuse a host without systemd or an unusable installation first: the wizard below writes a configuration
    # that can hold secrets.
    if shutil.which("systemctl") is None:
        console.print(_("[red]The daemon needs systemd, but systemctl was not found. Nothing was installed.[/red]"))
        return False
    if not _check_installable(console, Path(INSTALL_DIR)):
        return False
    if CreateConfig(console, "autopwn-daemon.conf", daemon=True) is False:
        return False
    return CopyFiles(console) is True


def _systemctl(console, *arguments):
    """Run systemctl; False (after saying why) when it is missing or reports an error."""
    try:
        result = subprocess.run(["systemctl", *arguments], env=child_environment(), stdin=subprocess.DEVNULL, timeout=120)
    except (OSError, subprocess.SubprocessError):
        console.print(_("[yellow]systemctl could not be run.[/yellow]"))
        return False
    return result.returncode == 0


def UninstallDaemon(console):
    """Remove what InstallDaemon created: the service and its configuration, which can hold secrets. The
    program (install.sh, pipx, a binary), the log file and the scan outputs in /opt/autopwn-suite stay."""
    if not is_root() or not system().lower() == "linux":
        console.print(_("Daemon can only be removed on [cyan]Linux[/cyan] and as [cyan]root[/cyan]!"))
        raise SystemExit(1)
    print_banner(console)
    service_path = Path(SERVICE_FILE)
    config_path = Path(INSTALL_DIR) / "autopwn-daemon.conf"

    console.print(_("Stopping and disabling the service ..."))
    if not _systemctl(console, "disable", "--now", "autopwn-daemon.service"):
        console.print(_("[yellow]The service could not be stopped and disabled; it may not be installed. Continuing.[/yellow]"))

    try:
        removed_unit = service_path.exists()
        service_path.unlink(missing_ok=True)
    except OSError as e:
        # Keep the configuration: a unit that is still there would start without it and restart forever.
        console.print(_("[red]Could not remove {service_path}: {error}[/red]").format(service_path=service_path, error=e))
        raise SystemExit(1) from e
    if removed_unit:
        console.print(_("[green]Removed {service_path}[/green]").format(service_path=service_path))
        if not _systemctl(console, "daemon-reload"):
            console.print(_("[yellow]systemd was not told about the removal; run: sudo systemctl daemon-reload[/yellow]"))
    else:
        console.print(_("No service file at {service_path}.").format(service_path=service_path))

    try:
        removed_config = config_path.exists()
        config_path.unlink(missing_ok=True)
    except OSError as e:
        console.print(_("[red]Could not remove {config_path}: {error}[/red]").format(config_path=config_path, error=e))
        raise SystemExit(1) from e
    if removed_config:
        console.print(_("[green]Removed {config_path}[/green]").format(config_path=config_path))

    console.print(_("[green]AutoPWN daemon removed.[/green]"))
    console.print(_("[blue]Left in place: the program, the log file /var/log/autopwn-daemon.log and the files in "
                    "{install_dir}. Remove the program with 'sudo bash uninstall.sh', 'pipx uninstall autopwn-suite' "
                    "or by deleting the binary.[/blue]").format(install_dir=INSTALL_DIR))
