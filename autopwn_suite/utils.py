# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
try:
    from os import getuid

    import distro
except ImportError:
    from ctypes import windll
import json
import os
from argparse import SUPPRESS, ArgumentParser, ArgumentTypeError
from configparser import ConfigParser
from configparser import Error as ConfigError
from datetime import datetime
from enum import Enum
from ipaddress import IPv4Address, IPv4Network
from itertools import pairwise
from os import get_terminal_size
from platform import platform, system
from re import search, sub
from socket import AF_INET, SOCK_DGRAM, socket
from subprocess import DEVNULL, PIPE, CalledProcessError, Popen, check_call
from sys import platform as sys_platform

from requests import get
from rich.text import Text

from autopwn_suite import i18n, update_checker
from autopwn_suite.credential_files import (
    NIST_API_KEY,
    SMTP_PASSWORD,
    WEBHOOK_URL,
    CredentialFileError,
    credential_from_environment,
)
from autopwn_suite.exclusions import parse_exclusions
from autopwn_suite.report import ReportMail, ReportType
from autopwn_suite.sarif_report import sarif_log
from autopwn_suite.subprocess_env import child_environment
from autopwn_suite.text import printable
from autopwn_suite.web.runtime import redact_target


class ScanMode(Enum):
    Normal = 0
    Noise = 1
    Evade = 2


DontAskForConfirmation = False

class ScanType(Enum):
    Ping = 0
    ARP = 1


def _port(value) -> int:
    try:
        port = int(value)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise ArgumentTypeError(f"invalid port {value!r} (--web-port or AUTOPWN_WEB_PORT): use a number from 1 to 65535")
    return port


def _smtp_port(value) -> int:
    try:
        port = int(value)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise ArgumentTypeError(f"invalid port {value!r} (-rpesp/--report-email-server-port): use a number from 1 to 65535")
    return port


def _seconds(value) -> int:
    """Non-negative whole seconds: the range the config loader already enforces for these settings."""
    try:
        seconds = int(value)
    except ValueError:
        seconds = -1
    if seconds < 0:
        raise ArgumentTypeError(f"invalid duration {value!r}: use a whole number of seconds, 0 or more")
    return seconds


def cli():
    argparser = ArgumentParser(
        description=_(
            "AutoPWN Suite | A project for scanning vulnerabilities and "
            "exploiting systems automatically."
        )
    )
    argparser.add_argument(
        "-v", "--version", help=_("Print version and exit."), action="store_true"
    )
    argparser.add_argument(
        "-y",
        "--yes-please",
        help=_("Don't ask for anything. (Full automatic mode)"),
        action="store_true",
        required=False,
        default=False,
    )
    argparser.add_argument(
        "-c",
        "--config",
        help=_("Specify a config file to use. (Default : None)"),
        default=None,
        required=False,
        metavar="CONFIG",
        type=str,
    )
    argparser.add_argument(
        "-nc",
        "--no-color",
        help=_("Disable colors."),
        default=False,
        required=False,
        action="store_true",
    )
    argparser.add_argument(
        "--lang",
        "--language",
        dest="language",
        default=None,
        choices=list(i18n.SUPPORTED_LANGUAGES),
        help=_(
            "Interface language. Setting this explicitly remembers it as "
            "the default for future runs. (Default: the AUTOPWN_LANG "
            "environment variable, your last explicit choice, the system "
            "locale, or English.)"
        ),
    )
    argparser.add_argument(
        "--daemon-install",
        help=_("Install the AutoPWN Suite daemon."),
        default=False,
        required=False,
        action="store_true",
    )
    argparser.add_argument(
        "--daemon-uninstall",
        help=_("Uninstall the AutoPWN Suite daemon."),
        default=False,
        required=False,
        action="store_true",
    )
    argparser.add_argument(
        "--create-config",
        help=_("Create a config file."),
        default=False,
        required=False,
        action="store_true",
    )
    scanargs = argparser.add_argument_group(_("Scanning"), _("Options for scanning"))
    scanargs.add_argument("--offline", action="store_true",
                         help=_("Use only the local vulnerability database; disable internet integrations."))
    scanargs.add_argument("--vuln-source", dest="vulnerability_source", default="auto",
                         choices=["auto", "online", "offline"],
                         help=_("CVE lookup source. auto searches a local database updated within 7 days, after refreshing "
                                "one older than a day; otherwise NVD, falling back to the local database on failure."))
    scanargs.add_argument("--vuln-db", default=None, metavar="PATH",
                         help=_("Path to a portable vulnerabilities.sqlite3 database."))
    databaseargs = argparser.add_argument_group(_("Vulnerability database"))
    databaseargs.add_argument("--update-vuln-db", action="store_true",
                             help=_("Download/update the complete NVD database, then exit. Requires internet."))
    databaseargs.add_argument("--vuln-db-status", action="store_true",
                             help=_("Show local vulnerability database status, then exit."))
    updateargs = argparser.add_argument_group(_("Self-update"), _("Check for or apply a newer AutoPWN Suite"))
    updateargs.add_argument("--check-update", action="store_true",
                           help=_("Check GitHub for a newer AutoPWN Suite, then exit. Requires internet."))
    updateargs.add_argument("--apply-update", action="store_true",
                           help=_(
                                "Fast-forward this git checkout to the latest release/commit "
                                "(see --update-channel), then exit. Requires internet, a git "
                                "checkout and a clean working tree."
                           ))
    updateargs.add_argument("--update-channel", dest="update_channel", default=None,
                           choices=["release", "commit"],
                           help=_(
                                "Compare/update against the latest GitHub release tag or the latest "
                                "commit on --update-branch. Setting this explicitly remembers it as "
                                "the default for future runs. (Default: release, or your last "
                                "explicit choice.)"
                           ))
    updateargs.add_argument("--update-branch", dest="update_branch", default="main", metavar="BRANCH",
                           help=_("Branch to compare against in commit mode. (Default: main)"))
    updateargs.add_argument("--update-repo", dest="update_repo", default=None, metavar="OWNER/REPO",
                           help=_("GitHub repo to check for updates. (Default: {repo})").format(
                                repo=update_checker.DEFAULT_REPO
                           ))
    scanargs.add_argument(
        "-t",
        "--target",
        help=_(
            "Target range to scan. This argument overwrites the hostfile "
            "argument. (192.168.0.1 or 192.168.0.0/24)"
        ),
        type=str,
        required=False,
        default=None,
    )
    scanargs.add_argument(
        "-hf",
        "--host-file",
        help=_("File containing a list of hosts to scan."),
        type=str,
        required=False,
        default=None,
    )
    scanargs.add_argument(
        "--exclude",
        help=_("Hosts to leave out of the scan: addresses, networks, ranges or hostnames, separated by commas."),
        type=str,
        required=False,
        default=None,
    )
    scanargs.add_argument(
        "--exclude-file",
        help=_("File containing hosts to leave out of the scan."),
        type=str,
        required=False,
        default=None,
    )
    scanargs.add_argument(
        "-sd",
        "--skip-discovery",
        help=_("Skips the host discovery phase."),
        required=False,
        default=False,
        action="store_true",
    )
    scanargs.add_argument(
        "-st",
        "--scan-type",
        help=_("Scan type."),
        type=str,
        required=False,
        default=None,
        choices=["arp", "ping"],
    )
    scanargs.add_argument(
        "-nf",
        "--nmap-flags",
        help=_(
            'Custom nmap flags to use for portscan. (Has to be specified '
            'like : -nf="-O")'
        ),
        default="",
        type=str,
        required=False,
    )
    scanargs.add_argument(
        "-s",
        "--speed",
        help=_("Scan speed. (Default : 3)"),
        default=3,
        type=int,
        required=False,
        choices=range(0, 6),
    )
    scanargs.add_argument(
        "-ht",
        "--host-timeout",
        help=_("Timeout for every host. (Default :240)"),
        default=240,
        type=_seconds,
        required=False,
    )
    scanargs.add_argument(
        "-a",
        "--api",
        help=_(
            "Specify API key for vulnerability detection for faster "
            "scanning. (Default : None)"
        ),
        default=None,
        type=str,
        required=False,
    )
    scanargs.add_argument(
        "-m",
        "--mode",
        help=_("Scan mode."),
        default="normal",
        type=str,
        required=False,
        choices=["evade", "noise", "normal"],
    )
    scanargs.add_argument(
        "-nt",
        "--noise-timeout",
        help=_("Noise mode timeout."),
        default=None,
        type=_seconds,
        required=False,
        metavar="TIMEOUT",
    )
    scanargs.add_argument(
        "-sed",
        "--skip-exploit-download",
        help=_("Skip downloading exploits."),
        default=False,
        required=False,
        action="store_true",
    )

    reportargs = argparser.add_argument_group(_("Reporting"), _("Options for reporting"))
    reportargs.add_argument(
        "-o",
        "--output",
        help=_("Output file name. Overrides output-folder."),
        default=None,
        type=str,
        required=False,
    )
    reportargs.add_argument(
        "-ot",
        "--output-type",
        help=_("Output file type. (Default : html)"),
        default="html",
        type=str,
        required=False,
        choices=["html", "txt", "svg", "json", "sarif"],
    )
    reportargs.add_argument(
        "-of",
        "--output-folder",
        help=_("Output file folder. (Default : outputs/)"),
        default="outputs",
        type=str,
        required=False,
    )
    reportargs.add_argument(
        "-rp",
        "--report",
        help=_("Report sending method."),
        type=str,
        required=False,
        default=None,
        choices=["email", "webhook"],
    )
    reportargs.add_argument(
        "-rpe",
        "--report-email",
        help=_("Email address to use for sending report."),
        type=str,
        required=False,
        default=None,
        metavar="EMAIL",
    )
    reportargs.add_argument(
        "-rpep",
        "--report-email-password",
        help=_("Password of the email report is going to be sent from."),
        type=str,
        required=False,
        default=None,
        metavar="PASSWORD",
    )
    reportargs.add_argument(
        "-rpet",
        "--report-email-to",
        help=_("Email address to send report to."),
        type=str,
        required=False,
        default=None,
        metavar="EMAIL",
    )
    reportargs.add_argument(
        "-rpef",
        "--report-email-from",
        help=_("Email to send from."),
        type=str,
        required=False,
        default=None,
        metavar="EMAIL",
    )
    reportargs.add_argument(
        "-rpes",
        "--report-email-server",
        help=_("Email server to use for sending report."),
        type=str,
        required=False,
        default=None,
        metavar="SERVER",
    )
    reportargs.add_argument(
        "-rpesp",
        "--report-email-server-port",
        help=_("Port of the email server."),
        type=_smtp_port,
        required=False,
        default=None,
        metavar="PORT",
    )
    reportargs.add_argument(
        "-rpw",
        "--report-webhook",
        help=_("Webhook to use for sending report."),
        type=str,
        required=False,
        default=None,
        metavar="WEBHOOK",
    )

    argparser.add_argument(
        "--insecure-tls",
        help=_(
            "Do not verify TLS certificates of scanned websites. Use only for targets you trust, "
            "such as lab systems with self-signed certificates. (Default: verify certificates)"
        ),
        default=False,
        required=False,
        action="store_true",
    )

    webuiargs = argparser.add_argument_group(_("Web UI"), _("Browser-based dashboard for controlling scans"))
    webuiargs.add_argument("--web-reset-account", action="store_true",
                           help=_("Reset the dashboard account to admin with a new random password, print it, then exit."))
    webuiargs.add_argument(
        "--web",
        help=_("Start the web UI dashboard (scans are launched from the browser)."),
        default=False,
        required=False,
        action="store_true",
    )
    webuiargs.add_argument(
        "--web-host",
        help=_(
            "Web UI bind address. Use 0.0.0.0 to listen on all interfaces; remote clients then "
            "require HTTPS. (Default: 127.0.0.1, env: AUTOPWN_WEB_HOST)"
        ),
        default=os.environ.get("AUTOPWN_WEB_HOST", "127.0.0.1"),
        type=str,
        required=False,
        metavar="HOST",
    )
    webuiargs.add_argument(
        "--web-port",
        help=_("Web UI port. (Default: 8080, env: AUTOPWN_WEB_PORT)"),
        default=os.environ.get("AUTOPWN_WEB_PORT", "8080"),
        type=_port,
        required=False,
        metavar="PORT",
    )

    args = argparser.parse_args()
    # Without defaults a second parse holds only the flags that were typed, which InitArgsConf must not replace.
    # Comparing values with the defaults would miss a flag typed with its default value.
    for action in argparser._actions:
        action.default = SUPPRESS
    args.typed_flags = frozenset(vars(argparser.parse_args()))
    return args


class fake_logger:
    def logger(self, exception_: str, message: str):
        pass


def is_root() -> bool:
    try:
        return getuid() == 0
    except Exception:
        return windll.shell32.IsUserAnAdmin() == 1


def GetIpAdress() -> str:
    s = socket(AF_INET, SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    PrivateIPAdress = s.getsockname()[0]
    return PrivateIPAdress


def _windows_ip_range(ip: str, ipconfig_output: bytes) -> str:
    """Return ip with the prefix length ipconfig shows for it."""
    # The labels are localized and not in a fixed encoding, so only the value
    # after the last colon is read. The mask is on the line after its address.
    values = [line.rpartition(b":")[2].strip() for line in ipconfig_output.splitlines()]
    for value, mask in pairwise(values):
        # A state such as "(Preferred)" can follow the address.
        if value.partition(b"(")[0].strip() != ip.encode():
            continue
        try:
            prefix = IPv4Network(f"0.0.0.0/{mask.decode()}").prefixlen
        except ValueError:
            # Not an address line, for example a gateway with the same value.
            continue
        if prefix:  # 0.0.0.0 would make the whole Internet the local range.
            return f"{ip}/{prefix}"
    raise RuntimeError(_("ipconfig shows no usable subnet mask for {ip}").format(ip=ip))


def _macos_ip_range(ip: str, ifconfig_output: bytes) -> str:
    """Return ip with the prefix length ifconfig shows for it."""
    for line in ifconfig_output.splitlines():
        # "inet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255"; a tunnel has "--> peer" after its address.
        fields = line.split()
        if fields[:2] != [b"inet", ip.encode()] or b"netmask" not in fields[:-1]:
            continue
        try:
            prefix = IPv4Network((0, str(IPv4Address(int(fields[fields.index(b"netmask") + 1], 16))))).prefixlen
        except ValueError:
            continue
        if prefix:  # 0x00000000 would make the whole Internet the local range.
            return f"{ip}/{prefix}"
    raise RuntimeError(_("ifconfig shows no usable subnet mask for {ip}").format(ip=ip))


def DetectIPRange() -> str:
    ip = GetIpAdress()
    if system().lower() == "windows":
        proc = Popen("ipconfig", stdout=PIPE)
        net_range = _windows_ip_range(ip, proc.communicate()[0])
    elif system().lower() == "darwin":  # macOS has no "ip" command.
        proc = Popen(["ifconfig"], stdout=PIPE, env=child_environment())
        net_range = _macos_ip_range(ip, proc.communicate()[0])
    else:
        proc = Popen(["ip", "-o", "-f", "inet", "addr", "show"], stdout=PIPE, env=child_environment())
        regex = rf"\b{ip}/\b([0-9]|[12][0-9]|3[0-2])\b"
        cmd_output = proc.stdout.read().decode()
        net_range = search(regex, cmd_output).group()
    return net_range


def InitAutomation(args) -> None:
    global DontAskForConfirmation
    if args.yes_please:
        DontAskForConfirmation = True
    else:
        DontAskForConfirmation = False


def read_file_any_encoding(filepath: str) -> str:
    # Try UTF-8 first; "utf-8-sig" drops the byte order mark that Windows editors and PowerShell write,
    # which would otherwise end up inside the key.
    try:
        with open(filepath, "r", encoding="utf-8-sig") as f:
            return f.readline().strip()
    except UnicodeError:
        pass
    # Try UTF-16 variations
    try:
        with open(filepath, "r", encoding="utf-16") as f:
            return f.readline().strip()
    except UnicodeError:
        try:
            with open(filepath, "r", encoding="utf-16-le") as f:
                return f.readline().strip()
        except UnicodeError:
            pass
    # Try latin-1 (very permissive)
    try:
        with open(filepath, "r", encoding="latin-1") as f:
            return f.readline().strip()
    except Exception:
        pass
    # As a last resort, replace undecodable characters
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        return f.readline().strip()


def _credential_file(variable, log):
    """Credential named by an *_FILE variable, or None; a bad file is reported, never printed."""
    try:
        return credential_from_environment(variable)
    except CredentialFileError as error:
        log.logger("error", str(error))
        return None


def InitArgsAPI(args, log) -> str:
    if args.api:
        apiKey = args.api
    elif (apiKey := _credential_file(NIST_API_KEY, log)) is not None:
        pass
    else:
        apiKey = None
        try:
            apiKey = read_file_any_encoding("api.txt")
        except FileNotFoundError:
            log.logger(
                "warning",
                _(
                    "No API key specified and no api.txt file found. "
                    "Vulnerability detection is going to be slower! "
                    "You can get your own NIST API key from "
                    "https://nvd.nist.gov/developers/request-an-api-key"
                ),
            )
        except PermissionError:
            log.logger("error", _("Permission denied while trying to read api.txt!"))
        except Exception as e:
            log.logger("error", _("Error reading api.txt: {error}").format(error=e))

    return apiKey


def InitArgsScanType(args, log) -> ScanType:
    scantype = ScanType.Ping
    if args.scan_type == "arp":
        if is_root():
            scantype = ScanType.ARP
        else:
            log.logger(
                "warning",
                _(
                    "You need to be root in order to run arp scan.\n"
                    "Changed scan mode to Ping Scan."
                ),
            )
    elif args.scan_type is None or args.scan_type == "":
        if is_root():
            scantype = ScanType.ARP

    return scantype


def read_host_file(path) -> list[str]:
    """The targets in a host file, one per line. Blank lines and lines that start with "#" are skipped."""
    with open(path, "r", encoding="utf-8-sig") as target_file:
        return [line.strip() for line in target_file.read().splitlines()
                if line.strip() and not line.lstrip().startswith("#")]


def InitArgsTarget(args, log):
    if args.target:
        target = args.target
    else:
        if args.host_file:
            # read targets from host file and insert all of them into an array
            try:
                target = read_host_file(args.host_file)
            except FileNotFoundError:
                log.logger("error", _("Host file not found!"))
            except PermissionError:
                log.logger("error", _("Permission denied while trying to read host file!"))
            except Exception:
                log.logger("error", _("Unknown error while trying to read host file!"))
            else:
                if not target:
                    log.logger("error", _("Host file contains no targets!"))
                    raise SystemExit(1)
                return target

            # An explicitly requested host list must not silently turn into a
            # scan of an automatically detected network after a read failure.
            raise SystemExit(1)
        else:
            if DontAskForConfirmation:
                try:
                    target = DetectIPRange()
                except Exception as e:
                    # -y promises not to ask, so nobody may be there to answer.
                    log.logger("error", _("Could not detect the local range: {error}").format(error=e))
                    log.logger("error", _("Set the target with -t or -hf."))
                    raise SystemExit(1) from None
            else:
                try:
                    target = input(_("Enter target range to scan : "))
                except KeyboardInterrupt:
                    raise SystemExit(_("Ctrl+C pressed. Exiting.")) from None

    return target


def InitArgsExclude(args, log) -> list:
    """The hosts to leave out. A list that cannot be read or has an invalid entry ends the run: without it the scan
    would reach hosts that the operator wanted to keep out."""
    text = args.exclude or ""
    if args.exclude_file:
        try:
            lines = read_host_file(args.exclude_file)
        except (OSError, UnicodeError) as exc:
            log.logger("error", _("The exclude file could not be read ({error_type}).").format(error_type=type(exc).__name__))
            raise SystemExit(1) from exc
        text = " ".join([text, *(line.split("#", 1)[0] for line in lines)])
    try:
        exclude = parse_exclusions(text)
    except ValueError as exc:
        raise SystemExit(_("Error: {error}").format(error=printable(str(exc)))) from exc
    if not exclude and (args.exclude or args.exclude_file):
        log.logger("warning", _("The exclusion list is empty; no host is left out."))
    return exclude


def InitArgsMode(args, log) -> ScanMode:
    scanmode = ScanMode.Normal

    if args.mode == "evade":
        if is_root():
            scanmode = ScanMode.Evade
            log.logger("info", _("Evasion mode enabled!"))
        else:
            log.logger(
                "error",
                _(
                    "You must be root to use evasion mode!"
                    " Switching back to normal mode ..."
                ),
            )
    elif args.mode == "noise":
        scanmode = ScanMode.Noise
        log.logger("info", _("Noise mode enabled!"))

    return scanmode


def InitReport(args, log) -> tuple:
    if not args.report:
        return ReportType.NONE, None

    if args.report == "email":
        Method = ReportType.EMAIL
        if args.report_email:
            ReportEmail = args.report_email
        else:
            ReportEmail = input(_("Enter your email address : "))

        if args.report_email_password:
            ReportMailPassword = args.report_email_password
        elif (ReportMailPassword := _credential_file(SMTP_PASSWORD, log)) is None:
            ReportMailPassword = input(_("Enter your email password : "))

        if args.report_email_to:
            ReportMailTo = args.report_email_to
        else:
            ReportMailTo = input(_("Enter the email address to send the report to : "))

        if args.report_email_from:
            ReportMailFrom = args.report_email_from
        else:
            ReportMailFrom = ReportEmail

        if args.report_email_server:
            ReportMailServer = args.report_email_server
        else:
            ReportMailServer = input(
                _("Enter the email server to send the report from : ")
            )
            if ReportMailServer == "smtp.gmail.com":
                log.logger(
                    "warning", _("Google no longer supports sending mails via SMTP.")
                )
                return ReportType.NONE, None

        if args.report_email_server_port:
            ReportMailPort = args.report_email_server_port
        else:
            while True:
                ReportMailPort = input(
                    _("Enter the email port to send the report from : ")
                )
                try:
                    int(ReportMailPort)
                    break
                except ValueError:
                    log.logger("error", _("Invalid port number!"))

        EmailObj = ReportMail(
            ReportEmail,
            ReportMailPassword,
            ReportMailTo,
            ReportMailFrom,
            ReportMailServer,
            int(ReportMailPort),
        )

        return Method, EmailObj

    elif args.report == "webhook":
        Method = ReportType.WEBHOOK
        if args.report_webhook:
            Webhook = args.report_webhook
        elif (Webhook := _credential_file(WEBHOOK_URL, log)) is None:
            Webhook = input(_("Enter your webhook URL : "))

        return Method, Webhook


def Confirmation(message) -> bool:
    if DontAskForConfirmation:
        return True

    while True:
        answer = input(message).strip().lower()
        if answer in ("", "y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print(_("Please answer y or n."))


def UserConfirmation(args) -> tuple[bool, bool, bool]:
    portscan = Confirmation(_("Do you want to scan ports? [Y/n] : "))
    if not portscan:
        return False, False, False

    vulnscan = Confirmation(_("Do you want to scan for vulnerabilities? [Y/n] : "))
    if not vulnscan:
        return True, False, False

    if args.skip_exploit_download or getattr(args, "offline", False) is True or getattr(args, "vulnerability_source", None) == "offline":
        return True, True, False
    else:
        downloadexploits = Confirmation(_("Do you want to download exploits? [Y/n] : "))

    return portscan, vulnscan, downloadexploits


def WebScan() -> bool:
    return Confirmation(_("Do you want to scan for web vulnerabilities? [Y/n] : "))


class NoHostsFound(SystemExit):
    """Discovery found nothing to scan. Uncaught it still ends the run with the message and status 1; the
    daemon loop catches it to wait for its next round instead of exiting."""


def GetHostsToScan(hosts, console) -> list[str]:
    if len(hosts) == 0:
        raise NoHostsFound(
            _("No hosts found! {time} - Scan completed.").format(
                time=datetime.now().strftime("%b %d %Y %H:%M:%S")
            )
        )

    index = 0
    for host in hosts:
        if not len(host) % 2 == 0:
            host += " "

        msg = Text.assemble(("[", "red"), (str(index), "cyan"), ("] ", "red"), host)

        console.print(msg, justify="center")

        index += 1

    if DontAskForConfirmation:
        return hosts

    console.print(
        "\n[yellow]"
        + _(
            "Enter the index number of the host you would like to enumurate further.\n"
            "Enter 'all' to enumurate all hosts.\n"
            "Enter 'exit' to exit "
        )
        + "[/yellow]"
    )

    invalid_host_message = _("Please enter a valid host number or 'all' or 'exit'")

    while True:
        host = input("────> ")
        Targets = hosts

        if host in hosts:
            Targets = [host]
            break
        else:
            if host == "all" or host == "":
                break
            elif host == "exit":
                raise SystemExit(
                    _("{time} - Scan completed.").format(
                        time=datetime.now().strftime("%b %d %Y %H:%M:%S")
                    )
                )
            else:
                try:
                    index = int(host)
                except ValueError:
                    console.print(invalid_host_message, style="red")
                    continue
                if 0 <= index < len(hosts):
                    Targets = [hosts[index]]
                    break
                else:
                    console.print(invalid_host_message, style="red")

    return Targets


def InitArgsConf(args, log) -> None:
    """Apply the config file to the options whose flag was not typed: flags > config file > defaults."""
    if not args.config:
        return

    typed_flags = getattr(args, "typed_flags", frozenset())
    # A target is used before a host file and an output path before an output folder, so a typed flag also
    # replaces the config option that would be used before it.
    replaced_by = {"target": "host_file", "output": "output_folder"}

    try:
        # Secrets, paths, Nmap flags and webhook URLs are case sensitive and may
        # contain literal percent signs. Only enum values should be normalized.
        config = ConfigParser(interpolation=None)
        if not config.read(args.config, encoding="utf-8-sig"):
            raise FileNotFoundError(args.config)

        options = {
            "AUTOPWN": [
                ("scan_interval", "scan_interval", "int"),
                ("target", "target", "text"),
                ("hostfile", "host_file", "text"),
                ("exclude", "exclude", "text"),
                ("excludefile", "exclude_file", "text"),
                ("scantype", "scan_type", "lower"),
                ("scan_type", "scan_type", "lower"),
                ("nmapflags", "nmap_flags", "text"),
                ("speed", "speed", "int"),
                ("apikey", "api", "text"),
                ("auto", "yes_please", "bool"),
                ("skip_exploit_download", "skip_exploit_download", "bool"),
                ("skip_discovery", "skip_discovery", "bool"),
                ("offline", "offline", "bool"),
                ("insecure_tls", "insecure_tls", "bool"),
                ("vulnerability_source", "vulnerability_source", "lower"),
                ("vuln_db", "vuln_db", "text"),
                ("mode", "mode", "lower"),
                ("noisetimeout", "noise_timeout", "int"),
                ("host_timeout", "host_timeout", "int"),
                ("output_folder", "output_folder", "text"),
                ("output_type", "output_type", "lower"),
            ],
            "REPORT": [
                ("output", "output", "text"),
                ("outputtype", "output_type", "lower"),
                ("outputfolder", "output_folder", "text"),
                ("method", "report", "lower"),
                ("email", "report_email", "text"),
                ("email_password", "report_email_password", "text"),
                ("email_to", "report_email_to", "text"),
                ("email_from", "report_email_from", "text"),
                ("email_server", "report_email_server", "text"),
                ("email_port", "report_email_server_port", "int"),
                ("webhook", "report_webhook", "text"),
            ],
            "WEBUI": [
                ("enabled", "web", "bool"),
                ("host", "web_host", "text"),
                ("port", "web_port", "int"),
            ],
        }
        for section, entries in options.items():
            for option, attribute, kind in entries:
                if not config.has_option(section, option):
                    continue
                if kind == "bool":
                    value = config.getboolean(section, option)
                elif kind == "int":
                    value = config.getint(section, option)
                else:
                    value = config.get(section, option)
                    if kind == "lower":
                        value = value.strip().lower()
                if attribute == "speed" and value not in range(6):
                    raise ValueError(_("speed must be between 0 and 5"))
                if attribute in ("scan_interval", "host_timeout", "noise_timeout") and value < 0:
                    raise ValueError(_("{option} must not be negative").format(option=option))
                if attribute in ("report_email_server_port", "web_port") and not 1 <= value <= 65535:
                    raise ValueError(_("{option} must be between 1 and 65535").format(option=option))
                choices = {
                    "scan_type": ("", "arp", "ping"),
                    "mode": ("normal", "noise", "evade"),
                    "output_type": ("html", "txt", "svg", "json", "sarif"),
                    "report": ("", "none", "email", "webhook"),
                    "vulnerability_source": ("auto", "online", "offline"),
                }
                if attribute in choices and value not in choices[attribute]:
                    raise ValueError(_("Invalid value for {section}.{option}").format(section=section, option=option))
                if attribute == "report" and value in ("", "none"):
                    value = None
                if attribute not in typed_flags and replaced_by.get(attribute) not in typed_flags:
                    setattr(args, attribute, value)

    except FileNotFoundError:
        log.logger("error", _("Config file not found!"))
        raise SystemExit(1) from None
    except PermissionError:
        log.logger("error", _("Permission denied while trying to read config file!"))
        raise SystemExit(1) from None
    except (ConfigError, ValueError) as error:
        log.logger("error", _("Invalid config file: {error}").format(error=error))
        raise SystemExit(1) from error


def install_nmap_linux(log) -> None:
    distro_ = distro.id().lower()
    try:
        if distro_ in [
            "ubuntu",
            "debian",
            "linuxmint",
            "raspbian",
            "kali",
            "parrot",
        ]:
            check_call(
                ["/usr/bin/sudo", "apt-get", "install", "nmap", "-y"],
                stderr=DEVNULL,
                env=child_environment(),
            )
        elif distro_ in ["arch", "manjaro"]:
            check_call(
                ["/usr/bin/sudo", "pacman", "-S", "nmap", "--noconfirm"],
                stderr=DEVNULL,
                env=child_environment(),
            )
        elif distro_ in ["fedora", "oracle"]:
            check_call(
                ["/usr/bin/sudo", "dnf", "install", "nmap", "-y"],
                stderr=DEVNULL,
                env=child_environment(),
            )
        elif distro_ in ["rhel", "centos"]:
            check_call(
                ["/usr/bin/sudo", "yum", "install", "nmap", "-y"],
                stderr=DEVNULL,
                env=child_environment(),
            )
        elif distro_ in ["sles", "opensuse"]:
            check_call(
                ["/usr/bin/sudo", "zypper", "--non-interactive", "install", "nmap"],
                stderr=DEVNULL,
                env=child_environment(),
            )
        else:
            raise CalledProcessError(1, "cmd")

    except FileNotFoundError:
        log.logger("error", _("Couldn't install nmap (Linux): /usr/bin/sudo was not found."))
        raise SystemExit(1) from None
    except CalledProcessError:
        if DontAskForConfirmation:
            log.logger("error", _("Couldn't install nmap (Linux)"))
            raise SystemExit(1) from None
        _distro_choice_ = input(
            _(
                "Cannot recognize the needed package manager for your system "
                "that seems to be running in: {distro} and {sys_platform}, "
                "{platform}, kindly select the correct package manager below "
                "to proceed to the installation, else, select, n.\n"
                "\t0 Abort installation\n"
                "\t1 apt-get\n\t2 dnf\n\t3 yum\n\t4 pacman\n\t5 zypper."
                "\nSelect option [0-5] >"
            ).format(distro=distro_, sys_platform=sys_platform, platform=platform())
        )
        pkg_cmds = {
            "1": ["/usr/bin/sudo", "apt-get", "install", "nmap", "-y"],
            "2": ["/usr/bin/sudo", "dnf", "install", "nmap", "-y"],
            "3": ["/usr/bin/sudo", "yum", "install", "nmap", "-y"],
            "4": ["/usr/bin/sudo", "pacman", "-S", "nmap", "--noconfirm"],
            "5": ["/usr/bin/sudo", "zypper", "--non-interactive", "install", "nmap"],
        }
        if _distro_choice_ in pkg_cmds:
            try:
                check_call(pkg_cmds[_distro_choice_], stderr=DEVNULL, env=child_environment())
            except (CalledProcessError, FileNotFoundError):
                log.logger("error", _("Couldn't install nmap (Linux)"))
                raise SystemExit(1) from None
        else:
            log.logger("error", _("Couldn't install nmap (Linux)"))
            raise SystemExit(1) from None


def install_nmap_windows(log) -> None:
    try:
        check_call(
            [
                "C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "winget",
                "install",
                "nmap",
                "--silent",
            ],
            stderr=DEVNULL,
        )
        log.logger("warning", _("Nmap is installed but shell restart is required."))
        raise SystemExit
    except CalledProcessError:
        log.logger("error", _("Couldn't install nmap! (Windows)"))
        raise SystemExit(1) from None


def install_nmap_mac(log) -> None:
    try:
        # Homebrew refuses to run as root, so it must not be started through sudo.
        check_call(["brew", "install", "nmap"], stderr=DEVNULL)
    except (CalledProcessError, FileNotFoundError):
        log.logger("error", _("Couldn't install nmap! (Mac)"))
        raise SystemExit(1) from None


def check_nmap(log, *, offline=False) -> None:
    try:
        check_call(["nmap", "-h"], stdout=DEVNULL, stderr=DEVNULL, env=child_environment())
    except (CalledProcessError, FileNotFoundError):
        log.logger("warning", _("Nmap is not installed."))
        if offline:
            raise SystemExit(_("Nmap must be installed before using offline mode.")) from None
        if Confirmation(_("Install Nmap on your system ({system})? [Y/n] : ").format(system=system())):
            platform_ = system().lower()
            if platform_ == "linux":
                install_nmap_linux(log)
            elif platform_ == "windows":
                install_nmap_windows(log)
            elif platform_ == "darwin":
                install_nmap_mac(log)
            else:
                raise SystemExit(_("Unknown OS! Auto installation not supported!")) from None
        else:
            log.logger("error", _("Denied permission to install Nmap."))
            raise SystemExit(1) from None


def ParamPrint(
    args,
    targetarg: str,
    scantype_name: ScanType,
    scanmode_name: ScanMode,
    apiKey: str,
    console,
    log,
    exclude=(),
) -> None:

    if not is_root():
        log.logger(
            "warning",
            _(
                "It is recommended to run this script as root"
                " since it is more silent and accurate."
            ),
        )

    term_width = get_terminal_width()

    output_label = _("Output file") if args.output else _("Output folder")

    msg = (
        "\n┌─[ " + _("Scanning with the following parameters") + " ]\n"
        + "├"
        + "─" * (term_width - 1)
        + "\n"
        + _("│\tTarget : {target}\n").format(target=[redact_target(item) for item in targetarg] if isinstance(targetarg, list) else redact_target(targetarg))
        + "│\t{label} : [yellow]{value}[/yellow]\n".format(
            label=output_label,
            value=args.output if args.output else args.output_folder,
        )
        + _("│\tAPI Key : {has_key}\n").format(has_key=type(apiKey) is str)
        + _("│\tAutomatic : {automatic}\n").format(automatic=DontAskForConfirmation)
    )

    if exclude:
        msg += _("│\tExcluded : {exclude}\n").format(exclude=", ".join(exclude))

    if args.skip_discovery:
        msg += _("│\tSkip discovery: True\n")

    if args.host_file:
        msg += _("│\tHostfile: {host_file}\n").format(host_file=args.host_file)

    if not args.host_timeout == 240:
        msg += _("│\tHost timeout: {host_timeout}\n").format(host_timeout=args.host_timeout)

    if scanmode_name == ScanMode.Normal:
        msg += (
            _("│\tScan type : [red]{scan_type}[/red]\n").format(scan_type=scantype_name.name)
            + _("│\tScan speed : {speed}\n").format(speed=args.speed)
        )
    elif scanmode_name == ScanMode.Evade:
        msg += (
            _("│\tScan mode : {scan_mode}\n").format(scan_mode=scanmode_name.name)
            + _("│\tScan type : [red]{scan_type}[/red]\n").format(scan_type=scantype_name.name)
            + _("│\tScan speed : {speed}\n").format(speed=args.speed)
        )
    elif scanmode_name == ScanMode.Noise:
        msg += _("│\tScan mode : {scan_mode}\n").format(scan_mode=scanmode_name.name)

    if args.nmap_flags is not None and args.nmap_flags != "":
        msg += _("│\tNmap flags : [blue]{nmap_flags}[/blue]\n").format(nmap_flags=args.nmap_flags)

    if args.report:
        msg += _("│\tReporting method : {report}\n").format(report=args.report)

    msg += "└" + "─" * (term_width - 1)

    console.print(msg)


def CheckConnection(log) -> bool:
    try:
        get("https://google.com", timeout=10)
    except Exception as e:
        log.logger("error", _("Connection failed."))
        log.logger("error", e)
        return False
    else:
        return True




def _report_name(target) -> str:
    """The target as a file name every platform accepts; Windows refuses `*`, `?` and `:` (a colon names a data stream).
    The query values of a URL are redacted first: the name is printed in the report and stays on disk."""
    return "multihost" if isinstance(target, list) else sub(r"[^A-Za-z0-9._-]", "_", redact_target(target))[:100]


def SaveOutput(console, out_type, output_file, output_folder, target, results=None, repeated=False) -> None:
    """Save the recorded console output, or for `json` and `sarif` the `results` of the scan. A generated name
    has the time too when the scan is `repeated`, so that a later round of the day keeps the earlier reports."""
    saved_at = datetime.now().strftime("%Y-%m-%d_%H-%M-%S" if repeated else "%Y-%m-%d")
    if output_file:
        # User provided a path, use it directly
        full_path = output_file
        # Ensure the directory exists
        os.makedirs(os.path.dirname(full_path) or '.', exist_ok=True)
    elif output_folder:
        os.makedirs(output_folder, exist_ok=True)
        full_path = os.path.join(output_folder, f"{saved_at}_{_report_name(target)}")
    else:
        # No path provided, create a default one in the 'outputs' directory
        output_dir = "outputs"
        os.makedirs(output_dir, exist_ok=True)
        full_path = os.path.join(output_dir, f"{saved_at}_{_report_name(target)}")

    # Ensure the file has the correct extension
    if not full_path.endswith(f".{out_type}"):
        full_path += f".{out_type}"

    if out_type == "html":
        console.save_html(full_path)
    elif out_type == "svg":
        console.save_svg(full_path)
    elif out_type == "txt":
        console.save_text(full_path)
    elif out_type == "json":
        with open(full_path, "w", encoding="utf-8") as output:
            json.dump(results, output, indent=2)
    elif out_type == "sarif":
        with open(full_path, "w", encoding="utf-8") as output:
            json.dump(sarif_log(results), output, indent=2)

    console.print(_("Report saved to [cyan]{path}[/cyan]").format(path=full_path))



def get_terminal_width() -> int:
    try:
        width, _ = get_terminal_size()
    except OSError:
        width = 80

    if system().lower() == "windows":
        width -= 1

    return width
