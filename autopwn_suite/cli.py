# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
import sys
from datetime import datetime
from platform import system
from time import sleep

from rich.console import Console

from autopwn_suite import __version__, i18n
from autopwn_suite.banners import print_banner
from autopwn_suite.daemon.daemon_installer import CreateConfig, InstallDaemon, UninstallDaemon
from autopwn_suite.exclusions import is_excluded, is_network_target
from autopwn_suite.getexploits import GetExploitsFromArray
from autopwn_suite.json_report import CliScanJob
from autopwn_suite.logger import Logger, console_safe
from autopwn_suite.nist_search import VulnerabilityLookup
from autopwn_suite.nmap_progress import check_flags, check_targets
from autopwn_suite.report import InitializeReport
from autopwn_suite.scanner import AnalyseScanResults, DiscoverHosts, NoiseScan, PortScan, PortScanFailed, RequestedNames, ResolveScanHosts
from autopwn_suite.searchvuln import SearchSploits
from autopwn_suite.text import printable
from autopwn_suite.update_checker import (
    UpdateCheckError,
    apply_update,
    check_for_updates,
    format_result,
    format_status,
    install_method,
    resolve_update_channel,
    update_hint,
)
from autopwn_suite.utils import (
    CheckConnection as CheckConnection,
)
from autopwn_suite.utils import (
    GetHostsToScan,
    InitArgsAPI,
    InitArgsConf,
    InitArgsExclude,
    InitArgsMode,
    InitArgsScanType,
    InitArgsTarget,
    InitAutomation,
    InitReport,
    NoHostsFound,
    ParamPrint,
    SaveOutput,
    ScanMode,
    UserConfirmation,
    WebScan,
    check_nmap,
    cli,
)
from autopwn_suite.vulnerability_db import database_status, update_database
from autopwn_suite.web.webvuln import web_endpoints, webvuln
from autopwn_suite.web_ui import FLASK_AVAILABLE, reset_web_account, start_server


def _target_error(exc: ValueError) -> SystemExit:
    """The run's exit for a target list that fails validation."""
    return SystemExit(_("Error: {error}").format(error=printable(str(exc), multiline=True)))


def _prepare_local_database(db_path, console, log) -> None:
    """Before an auto scan: refresh a local NVD database that is a day old, and recommend one where there is none
    or it is too old for auto to search."""
    status = database_status(db_path)
    if status["refresh_due"]:
        console.print(_("Refreshing the local NVD database, last updated {updated_at} ...").format(
            updated_at=console_safe(status["updated_at"])))
        try:
            status = update_database(db_path, lambda msg, current, total: console.print(f"[{current}/{total}] {msg}"))
        except Exception:
            log.logger("warning", _("The local NVD database could not be refreshed; the previous one is kept."))
            status = database_status(db_path)
    if not status["ready"]:
        log.logger("info", _("Tip: download the local NVD database with --update-vuln-db. Auto scans then search it "
                             "instead of NVD, which is faster and needs no API key, and refresh it daily."))
    elif not status["fresh"]:
        log.logger("warning", _("The local NVD database was last updated {updated_at}, more than 7 days ago, so this "
                                "scan searches NVD online. Run --update-vuln-db to update it.").format(
                                    updated_at=console_safe(status["updated_at"])))


def StartScanning(
    args, targetarg, scantype, scanmode, apiKey, console, console2, log, lookup=None, job=None, exclude=()
) -> None:

    offline = getattr(args, "offline", False) is True or getattr(args, "vulnerability_source", None) == "offline"
    if offline:
        check_nmap(log, offline=True)
        args.nmap_flags = (args.nmap_flags + " -n").strip()
    else:
        check_nmap(log)

    # Before any traffic: a daemon restarted by systemd would otherwise rediscover the network every few seconds.
    if isinstance(args.nmap_flags, str):
        try:
            check_flags(args.nmap_flags, exclude)
        except ValueError as exc:
            raise _target_error(exc) from exc

    if scanmode == ScanMode.Noise or not args.skip_discovery:
        try:
            check_targets(targetarg)
        except ValueError as exc:
            raise _target_error(exc) from exc

    excluding = {"exclude": exclude} if exclude else {}
    if scanmode == ScanMode.Noise:
        NoiseScan(targetarg, log, console, scantype, args.noise_timeout, **({"offline": True} if offline else {}), **excluding)

    names = {}
    if not args.skip_discovery:
        hosts = DiscoverHosts(targetarg, console, scantype, scanmode, offline=offline, names=names, **excluding)
        Targets = GetHostsToScan(hosts, console)
    else:
        Targets = []
        for host in targetarg if isinstance(targetarg, list) else [targetarg]:
            if is_excluded(host, exclude):
                log.logger("info", _("Target {target} is excluded.").format(target=host))
            else:
                Targets.append(host)
        if not Targets:
            raise NoHostsFound(_("Every target is excluded; nothing was scanned."))

    ScanPorts, ScanVulns, DownloadExploits = UserConfirmation(args)
    # Web probes can follow server redirects; keep strict offline mode scoped
    # to Nmap and local CVE lookups.
    ScanWeb = False if offline else WebScan()
    if offline:
        DownloadExploits = False
    if job is not None:
        job.config.update(scan_ports=ScanPorts, scan_vulns=ScanPorts and ScanVulns, scan_web=ScanWeb)

    failed = []
    for host in Targets:
        web_targets = [host]
        web_ports = []
        web_scan_result = None
        if ScanPorts:
            try:
                PortScanResults = PortScan(
                    host, log, args.speed, args.host_timeout, scanmode, args.nmap_flags, os_detection=True, **excluding
                )
            except PortScanFailed as exc:
                log.logger("error", _("Port scan failed for {target}.").format(target=host))
                # On stderr, so that the reason stays out of the recorded output (see main).
                print(str(exc), file=sys.stderr, flush=True)
                if job is not None:
                    job.record_failed_scan(host)
                failed.append(printable(str(host)))
                continue
            PortArray = AnalyseScanResults(PortScanResults, log, console, host)
            web_ports = PortArray
            web_scan_result = PortScanResults
            web_targets = ResolveScanHosts(PortScanResults, host)
            if job is not None:
                job.record_scan(PortScanResults, host, web_targets, PortArray, ScanVulns)
            if ScanVulns:
                for resolved_host in web_targets:
                    host_ports = [row for row in PortArray if row[0] == resolved_host]
                    if not host_ports:
                        continue
                    record = job.lookup_callbacks(PortScanResults, resolved_host) if job is not None else {}
                    VulnsArray = (SearchSploits(host_ports, log, console, console2, apiKey, lookup=lookup,
                                                scan_result=PortScanResults, **record)
                                  if lookup is not None else SearchSploits(host_ports, log, console, console2, apiKey,
                                                                           scan_result=PortScanResults, **record))
                    if job is not None:
                        job.finish_lookup(resolved_host)
                    # DownloadExploits is already False when the operator chose offline, so the fallback to the
                    # local database after a failed NVD request does not need to be checked here.
                    if DownloadExploits and VulnsArray:
                        GetExploitsFromArray(VulnsArray, log, console, console2, resolved_host)

        if ScanWeb and (ScanPorts or not is_network_target(host)):
            for resolved_host in web_targets:
                requested = names.get(resolved_host)
                if not requested and web_scan_result is not None:
                    requested = RequestedNames(web_scan_result[resolved_host])
                for endpoint in web_endpoints(resolved_host, web_ports, web_scan_result, requested or ()):
                    record = job.web_callbacks(resolved_host, endpoint) if job is not None else {}
                    if getattr(args, "insecure_tls", False) is True:
                        webvuln(endpoint, log, console, controls={"verify_tls": False}, **record)
                    else:
                        webvuln(endpoint, log, console, **record)

    if failed:
        raise PortScanFailed(_("Port scan failed for {target}.").format(target=", ".join(dict.fromkeys(failed))))

    console.print(
        "{time} - Scan completed.".format(
            time=datetime.now().strftime("%b %d %Y %H:%M:%S")
        )
    )


def main() -> None:
    language = i18n.install(i18n.peek_lang_flag(sys.argv[1:]))

    args = cli()
    if args.language is not None and args.language != language:
        i18n.install(args.language)
    if args.no_color:
        console = Console(record=True, color_system=None)
        console2 = Console(record=False, color_system=None)
    else:
        console = Console(record=True, color_system="truecolor")
        console2 = Console(record=False, color_system="truecolor")
    log = Logger(console)

    if args.version:
        print(_("AutoPWN Suite v{version}").format(version=__version__))
        raise SystemExit
    elif args.daemon_install:
        if not InstallDaemon(console):
            raise SystemExit(1)
        raise SystemExit
    elif args.daemon_uninstall:
        UninstallDaemon(console)
        raise SystemExit
    elif args.create_config:
        CreateConfig(console)
        raise SystemExit

    if args.config:
        InitArgsConf(args, log)

    if getattr(args, "web_reset_account", False) is True:
        try:
            reset_web_account()
        except (OSError, RuntimeError) as exc:
            log.logger("error", _("Dashboard account could not be reset. Check access to AUTOPWN_DATA_DIR."))
            raise SystemExit(1) from exc
        return

    offline = getattr(args, "offline", False) is True or getattr(args, "vulnerability_source", None) == "offline"
    db_path = getattr(args, "vuln_db", None)
    if getattr(args, "update_vuln_db", False) is True:
        if offline:
            raise SystemExit(_("Database downloads require internet. Run --update-vuln-db without --offline."))
        try:
            status = update_database(db_path, lambda msg, current, total: console.print(f"[{current}/{total}] {msg}"))
        except Exception as exc:
            log.logger("error", _("Database update failed; previous database preserved: {error}").format(error=exc))
            raise SystemExit(1) from exc
        console.print(_("Stored {count} CVEs at {path}; updated {updated_at}.").format(
            count=status['count'], path=status['path'], updated_at=status['updated_at']))
        return
    if getattr(args, "vuln_db_status", False) is True:
        status = database_status(db_path)
        console.print(status)
        if status["update_recommended"]:
            log.logger("warning", _("The database was built by an earlier version and has no CPE product index, "
                                    "so scans find fewer CVEs. Run --update-vuln-db while connected to add it."))
        return
    apply = getattr(args, "apply_update", False) is True
    if apply or getattr(args, "check_update", False) is True:
        if offline:
            raise SystemExit(_("Updates require internet. Run --check-update or --apply-update without --offline."))
        channel = resolve_update_channel(args.update_channel)
        try:
            if apply:
                result = apply_update(channel=channel, branch=args.update_branch, repo=args.update_repo)
                console.print(console_safe(format_result(result)))
            else:
                status = check_for_updates(__version__, channel=channel, branch=args.update_branch,
                                           repo=args.update_repo)
                console.print(console_safe(format_status(status)))
                if status.update_available:
                    console.print(console_safe(update_hint(install_method())))
        except UpdateCheckError as exc:
            log.logger("error", console_safe(exc))
            raise SystemExit(1) from exc
        return

    # ── Web UI mode: server only, scans are launched from the browser ───────────
    if getattr(args, "web", False):
        try:
            if not FLASK_AVAILABLE:
                console.print(_("[red]Flask not found. Install it with: pip install flask flask-cors[/red]"))
                raise SystemExit(1)
            web_host = getattr(args, "web_host", "127.0.0.1")
            web_port = getattr(args, "web_port", 8080)
            print_banner(console)
            # start_server blocks until Ctrl+C
            start_server(host=web_host, port=web_port, version=__version__,
                         offline=offline, database=db_path)
        except KeyboardInterrupt:
            raise SystemExit(_("\nWeb UI closed.")) from None
        raise SystemExit
    # ─────────────────────────────────────────────────────────────────────────

    print_banner(console)

    InitAutomation(args)
    if offline and not args.target and not args.host_file:
        raise SystemExit(_("Specify --target or --host-file in offline mode; use IP addresses for airgapped scans."))
    targetarg = InitArgsTarget(args, log)
    exclude = InitArgsExclude(args, log)
    scantype = InitArgsScanType(args, log)
    scanmode = InitArgsMode(args, log)
    apiKey = None if offline else InitArgsAPI(args, log)
    ReportMethod, ReportObject = (None, None) if offline else InitReport(args, log)

    ParamPrint(args, targetarg, scantype, scanmode, apiKey, console, log, exclude)

    if not hasattr(args, "scan_interval"):
        args.scan_interval = None
    repeated = bool(args.scan_interval and args.scan_interval > 0)
    source = "offline" if offline else args.vulnerability_source
    if source == "auto":
        _prepare_local_database(db_path, console, log)
    try:
        lookup = VulnerabilityLookup(source, db_path, lazy=True)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    job = None
    if args.output_type in ("json", "sarif"):
        job = CliScanJob(targetarg, {
            "mode": scanmode.name.lower(), "scan_type": scantype.name.lower(), "speed": args.speed,
            "host_timeout": args.host_timeout, "skip_discovery": args.skip_discovery, "nmap_flags": args.nmap_flags,
            "vulnerability_source": source, "exclude": ", ".join(exclude)})
    no_hosts = failure = None
    try:
        if lookup.local:
            console.print(_("Local NVD database: {count} CVEs; updated {updated_at}. Findings are possible vulnerabilities.").format(
                count=lookup.local.metadata['count'], updated_at=console_safe(lookup.local.metadata['updated_at'])))
        StartScanning(args, targetarg, scantype, scanmode, apiKey, console, console2, log, lookup=lookup, job=job, exclude=exclude)
    except NoHostsFound as exc:
        # With a scan interval (the daemon) an empty discovery is a finished round: exiting would make systemd
        # restart the service after 5 seconds, which discovers again and again instead of waiting.
        if not repeated:
            raise
        no_hosts = exc
    except (RuntimeError, PortScanFailed) as exc:
        # A lookup or Nmap failure late in a long scan must not discard the output recorded so far. The
        # reason stays the exit text on stderr (the lookup has logged its own); it is not added to the report.
        if not isinstance(exc, PortScanFailed):
            log.logger("warning", _("The scan did not finish; saving the output recorded so far."))
        elif not offline:
            # Every target was attempted, so the report is sent as after a completed scan. It comes before
            # SaveOutput, which clears the recorded console output.
            try:
                InitializeReport(ReportMethod, ReportObject, log, console)
            except OSError:  # its temporary file; a failed delivery is only logged
                log.logger("error", _("The report could not be sent."))
        try:
            SaveOutput(console, args.output_type, args.output, args.output_folder, targetarg,
                       job.finish(exc) if job is not None else None, repeated)
        except OSError:
            log.logger("error", _("The recorded output could not be saved."))
        # With a scan interval (the daemon) a failed round also waits for the next one: exiting now would make
        # systemd restart the service after 5 seconds and scan the network again and again while the failure lasts.
        if not repeated:
            raise SystemExit(str(exc)) from exc
        failure = exc
    finally:
        lookup.close()

    if failure is not None:
        # The text a single run exits with, on stderr now and not after the wait; the exit status follows it.
        print(str(failure), file=sys.stderr, flush=True)
    elif no_hosts is not None:
        console.print(str(no_hosts))  # nothing was scanned: no report and no output file
    else:
        # Only an offline mode the operator chose suppresses the report; an automatic fallback to the local
        # database (lookup.source) concerns NVD, not SMTP or the webhook.
        if not offline:
            InitializeReport(ReportMethod, ReportObject, log, console)
        SaveOutput(console, args.output_type, args.output, args.output_folder, targetarg,
                   job.finish() if job is not None else None, repeated)

    if repeated:
        console.print(_("Sleeping for {seconds} seconds...").format(seconds=args.scan_interval))
        sleep(args.scan_interval)
    if failure is not None:
        raise SystemExit(1) from failure


def _write_utf8_when_redirected() -> None:
    """Windows gives redirected or piped output the ANSI code page, which cannot encode the banner and
    the box-drawing text, so the first print would raise UnicodeEncodeError. A console is unaffected."""
    if system().lower() != "windows":
        return
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and not stream.isatty():
            stream.reconfigure(encoding="utf-8", errors="replace")


def run() -> None:
    _write_utf8_when_redirected()
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(_("Ctrl+C pressed. Exiting.")) from None


if __name__ == "__main__":
    run()
