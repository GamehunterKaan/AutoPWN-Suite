# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""End-to-end scan orchestration using real local CVEs and mocked Nmap only."""
import importlib
import io
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tests.auth_helpers import authenticated_app
from tests.unit.test_vulnerability_db import feed_server as feed_server  # Shared pytest fixture.


@pytest.fixture
def local_database(feed_server, monkeypatch):
    from autopwn_suite.vulnerability_db import update_database
    path = feed_server[3]
    update_database(path)
    # Reads and offline scans must not even instantiate a downloader.
    monkeypatch.setattr("requests.Session", lambda: pytest.fail("Offline scan tried HTTP"))
    monkeypatch.setattr("autopwn_suite.nist_search.get", lambda *a, **k: pytest.fail("Offline scan contacted NVD"))
    monkeypatch.setattr("requests.sessions.Session.request", lambda *a, **k: pytest.fail("Test tried a real HTTP request"))
    monkeypatch.setattr("autopwn_suite.nmap_backend.PortScanner.__init__", lambda *a, **k: pytest.fail("Test tried real Nmap"))
    return path


def nmap_observation():
    result = MagicMock()
    result.all_hosts.return_value = ["192.168.1.10"]
    result.__getitem__.return_value = {"addresses": {"ipv4": "192.168.1.10"},
                                       "tcp": {22: {"state": "open", "name": "ssh",
                                                    "product": "OpenSSH", "version": "8.2p1"}}}
    return result


def test_python_api_scans_with_local_cves_and_no_http(local_database, monkeypatch):
    import autopwn_suite.api as api
    nm = nmap_observation()
    monkeypatch.setattr(api, "PortScanner", lambda: nm)
    scanner = api.AutoScanner()
    result = scanner.scan("192.168.1.10", offline=True, vuln_db=local_database)
    vulnerability = result["192.168.1.10"]["vulns"]["OpenSSH"]["CVE-2025-1234"]
    assert vulnerability["data_source"] == "offline"
    assert vulnerability["database_updated_at"]
    assert "-n" in nm.scan.call_args.kwargs["arguments"]


def test_cli_offline_scan_has_no_online_side_effects(local_database, monkeypatch):
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--offline", "--vuln-db", str(local_database),
                                    "-t", "192.168.1.10", "-y", "--skip-discovery"])
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(autopwn, "AnalyseScanResults", lambda *a: [["192.168.1.10", 22, "ssh", "OpenSSH", "8.2p1"]])
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock())
    for name in ("CheckConnection", "InitArgsAPI", "InitReport", "InitializeReport", "GetExploitsFromArray", "WebScan", "webvuln"):
        monkeypatch.setattr(autopwn, name, lambda *a, **k: pytest.fail("Offline CLI invoked " + name))
    autopwn.main()
    autopwn.SaveOutput.assert_called_once()
    assert "-n" in autopwn.PortScan.call_args.args[-1]


@pytest.mark.parametrize("source, report_sent", [("auto", True), ("offline", False)])
def test_cli_report_follows_the_offline_choice_not_the_nvd_fallback(local_database, monkeypatch, source, report_sent):
    """An automatic fallback concerns NVD only; the webhook report is skipped solely when offline was chosen."""
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    from autopwn_suite.report import ReportType
    monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)  # -y sets it; restored afterwards.
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    webhook = "https://hooks.example.test/h"
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--vuln-source", source, "--vuln-db", str(local_database),
                                    "-t", "192.168.1.10", "-y", "--skip-discovery", "--skip-exploit-download",
                                    "--api", "unused", "--report", "webhook", "--report-webhook", webhook])
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(autopwn, "AnalyseScanResults", lambda *a: [["192.168.1.10", 22, "ssh", "OpenSSH", "8.2p1"]])
    monkeypatch.setattr(autopwn, "WebScan", lambda: False)
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock())
    monkeypatch.setattr(autopwn, "InitializeReport", MagicMock())
    unreachable = MagicMock(side_effect=RuntimeError("NVD unreachable"))
    monkeypatch.setattr("autopwn_suite.nist_search.searchCVE", unreachable)
    # A database more than 7 days old, which auto does not search first; its refresh is tested on its own.
    from tests.unit.test_vulnerability_db import set_updated_at
    set_updated_at(local_database, (datetime.now(timezone.utc) - timedelta(days=8)).isoformat())
    monkeypatch.setattr(autopwn, "_prepare_local_database", lambda *a: None)

    autopwn.main()

    if report_sent:
        unreachable.assert_called_once()  # NVD was tried, failed, and the scan went on with the local database.
        assert autopwn.InitializeReport.call_count == 1
        assert autopwn.InitializeReport.call_args.args[:2] == (ReportType.WEBHOOK, webhook)
    else:
        unreachable.assert_not_called()
        autopwn.InitializeReport.assert_not_called()


@pytest.mark.parametrize("save_failure", [None, OSError("disk full")], ids=["saved", "disk-full"])
def test_cli_keeps_the_recorded_output_when_the_lookup_aborts_the_scan(tmp_path, monkeypatch, save_failure):
    """NVD fails and no local database exists: the scan stops with exit status 1 but its output is saved,
    and a failure to save it does not hide why the scan stopped."""
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)  # -y sets it; restored afterwards.
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--vuln-source", "auto", "--vuln-db", str(tmp_path / "missing.sqlite3"),
                                    "-t", "192.0.2.10", "-y", "--skip-discovery", "--skip-exploit-download",
                                    "--api", "unused"])
    logger = MagicMock()
    monkeypatch.setattr(autopwn, "Logger", lambda console: logger)
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(autopwn, "AnalyseScanResults", lambda *a: [["192.0.2.10", 22, "ssh", "OpenSSH", "8.2p1"]])
    monkeypatch.setattr(autopwn, "WebScan", lambda: False)
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock(side_effect=save_failure))
    monkeypatch.setattr(autopwn, "InitializeReport", MagicMock())
    monkeypatch.setattr("autopwn_suite.nist_search.searchCVE", MagicMock(side_effect=RuntimeError("HTTP 429")))

    with pytest.raises(SystemExit) as stopped:
        autopwn.main()

    # A text exit code is printed to stderr and the process exits with status 1, as before the output was saved.
    assert isinstance(stopped.value.code, str)
    assert "NVD lookup failed" in stopped.value.code and "local vulnerability database" in stopped.value.code
    autopwn.SaveOutput.assert_called_once()
    autopwn.InitializeReport.assert_not_called()
    logged = [(call.args[0], str(call.args[1])) for call in logger.logger.call_args_list]
    assert sum(text == stopped.value.code for _, text in logged) == 1  # Logged once, by the lookup, not again here.
    assert any(level == "warning" and "did not finish" in text for level, text in logged)
    assert any(level == "error" and text == "The recorded output could not be saved." for level, text in logged) == bool(save_failure)


def test_cli_keeps_the_recorded_output_when_host_discovery_fails(tmp_path, monkeypatch):
    """README: a scan that stops on a RuntimeError such as a failed host discovery saves its output and ends with its text."""
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)  # -y sets it; restored afterwards.
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--offline", "--vuln-db", str(tmp_path / "missing.sqlite3"),
                                    "-t", "192.0.2.10", "-y", "--skip-exploit-download"])
    nm = MagicMock()
    nm.scan.side_effect = RuntimeError("nmap exploded")
    monkeypatch.setattr(scanner, "PortScanner", lambda: nm)
    monkeypatch.setattr(autopwn, "Logger", lambda console: MagicMock())
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "VulnerabilityLookup", MagicMock())
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock())

    with pytest.raises(SystemExit) as stopped:
        autopwn.main()

    assert stopped.value.code == "nmap exploded"
    autopwn.SaveOutput.assert_called_once()


def test_database_management_commands_do_not_start_a_scan(local_database, monkeypatch):
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    scan = MagicMock()
    monkeypatch.setattr(autopwn, "StartScanning", scan)
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--vuln-db-status", "--vuln-db", str(local_database)])
    autopwn.main()
    updater = MagicMock(return_value={"count": 2, "path": str(local_database), "updated_at": "2026-10-09"})
    monkeypatch.setattr(autopwn, "update_database", updater)
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--update-vuln-db", "--vuln-db", str(local_database)])
    autopwn.main()
    updater.assert_called_once()
    scan.assert_not_called()
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--offline", "--update-vuln-db"])
    with pytest.raises(SystemExit, match="require internet"):
        autopwn.main()
    updater.assert_called_once()


def test_the_database_status_command_advises_updating_a_mirror_without_the_cpe_index(local_database, monkeypatch):
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    from tests.unit.test_vulnerability_db import drop_cpe_index
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    logger = MagicMock()
    monkeypatch.setattr(autopwn, "Logger", lambda console: logger)
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--vuln-db-status", "--vuln-db", str(local_database)])
    autopwn.main()
    assert not [call for call in logger.logger.call_args_list if "CPE product index" in str(call)]
    drop_cpe_index(local_database)
    autopwn.main()
    advice = [call.args for call in logger.logger.call_args_list if "CPE product index" in str(call)]
    assert len(advice) == 1 and advice[0][0] == "warning" and "--update-vuln-db" in advice[0][1]


@pytest.mark.parametrize("flag", ["--check-update", "--apply-update"])
@pytest.mark.parametrize("offline_flags", [["--offline"], ["--vuln-source", "offline"]])
def test_update_commands_refuse_offline_and_never_reach_github(monkeypatch, flag, offline_flags):
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr("requests.sessions.Session.request", lambda *a, **k: pytest.fail("Offline update tried HTTP"))
    for name in ("check_for_updates", "apply_update", "resolve_update_channel"):
        monkeypatch.setattr(autopwn, name, lambda *a, **k: pytest.fail("Offline CLI invoked " + name))
    monkeypatch.setattr("sys.argv", ["autopwn.py", *offline_flags, flag])
    with pytest.raises(SystemExit, match="require internet"):
        autopwn.main()


def test_offline_discovery_disables_reverse_dns(monkeypatch):
    from autopwn_suite.scanner import DiscoverHosts, TestArp, TestPing
    from autopwn_suite.utils import ScanType
    scanner = importlib.import_module("autopwn_suite.scanner")
    nm = nmap_observation()
    monkeypatch.setattr(scanner, "PortScanner", lambda: nm)
    TestPing("192.168.1.10", offline=True)
    assert "-n" in nm.scan.call_args.kwargs["arguments"]
    TestArp("192.168.1.10", offline=True)
    assert "-n" in nm.scan.call_args.kwargs["arguments"]
    assert DiscoverHosts("192.168.1.10", MagicMock(), ScanType.Ping, offline=True) == ["192.168.1.10"]
    assert "-n" in nm.scan.call_args.kwargs["arguments"]


def test_offline_missing_nmap_never_attempts_install(monkeypatch):
    utils = importlib.import_module("autopwn_suite.utils")
    monkeypatch.setattr(utils, "check_call", MagicMock(side_effect=FileNotFoundError))
    installer = MagicMock()
    for name in ("install_nmap_windows", "install_nmap_linux", "install_nmap_mac"):
        monkeypatch.setattr(utils, name, installer)
    with pytest.raises(SystemExit, match="installed before"):
        utils.check_nmap(MagicMock(), offline=True)
    installer.assert_not_called()


@pytest.fixture
def web(monkeypatch, tmp_path):
    pytest.importorskip("flask")
    wu = importlib.import_module("autopwn_suite.web_ui")
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", tmp_path / "vulnerabilities.sqlite3")
    monkeypatch.setattr(wu, "_OFFLINE_ONLY", False)
    monkeypatch.setattr(wu, "_settings", {})
    monkeypatch.setattr(wu, "_SETTINGS_FILE", tmp_path / "settings.json")
    monkeypatch.setattr(wu, "_scans", {})
    monkeypatch.setattr(wu, "_database_update", {"running": False, "message": "", "current": 0, "total": 0, "error": None})
    monkeypatch.setattr(wu, "_profiles", {})
    monkeypatch.setattr(wu, "_PROFILES_FILE", tmp_path / "profiles.json")
    app = authenticated_app(wu, Path(wu.__file__).parent / "web_ui_static")
    app.config["TESTING"] = True
    return wu, app.test_client()


def test_web_offline_job_uses_database_and_skips_notifications(web, local_database, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults", lambda *a: [["192.168.1.10", 22, "ssh", "OpenSSH", "8.2p1", "tcp"]])
    notifications = MagicMock()
    monkeypatch.setattr(wu, "_send_email", notifications)
    monkeypatch.setattr(wu, "_send_webhook", notifications)
    job = wu.ScanJob("offline", "192.168.1.10", {"target": "192.168.1.10", "skip_discovery": True,
                                                 "vulnerability_source": "offline"})
    wu._run_scan(job)
    assert job.status == "completed"
    findings = job.hosts_list()[0]["vulns"]
    assert findings[0]["cve"] == "CVE-2025-1234" and findings[0]["data_source"] == "offline"
    assert findings[0]["categories"] == ["other"]  # no CWE and no impact words in the sample record
    assert job.config["vulnerability_source_used"] == "offline"
    assert job.config["vulnerability_database_updated_at"]
    notifications.assert_not_called()
    status = client.get("/api/vulnerability-database").json
    assert status["count"] == 2 and status["update_recommended"] is False and status["update_reason"] is None
    export = client.get("/api/vulnerability-database/download")
    assert export.status_code == 200 and export.data == local_database.read_bytes()
    export.close()


def test_dashboard_nvd_fallback_does_not_make_the_scan_offline(web, local_database, monkeypatch):
    """Offline mode is the operator's choice. A scan that fell back to the local database after NVD failed
    still runs its web checks and sends its notifications, like the CLI (see the report test above)."""
    from tests.unit.test_vulnerability_db import set_updated_at
    wu, _ = web
    # A database more than 7 days old: auto tries NVD first instead of searching it.
    set_updated_at(local_database, (datetime.now(timezone.utc) - timedelta(days=8)).isoformat())
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults", lambda *a: [["192.168.1.10", 22, "ssh", "OpenSSH", "8.2p1", "tcp"]])
    unreachable = MagicMock(side_effect=RuntimeError("NVD unreachable"))
    monkeypatch.setattr("autopwn_suite.nist_search.searchCVE", unreachable)
    web_checks = MagicMock()
    monkeypatch.setattr(importlib.import_module("autopwn_suite.web.webvuln"), "webvuln", web_checks)
    notifications = MagicMock()
    monkeypatch.setattr(wu, "_send_email", notifications)
    monkeypatch.setattr(wu, "_send_webhook", notifications)
    monkeypatch.setattr(wu.threading, "Thread", lambda target, args=(), **kwargs: MagicMock(start=lambda: target(*args)))
    job = wu.ScanJob("fallback", "192.168.1.10", {"target": "192.168.1.10", "skip_discovery": True,
                                                  "scan_web": True, "vulnerability_source": "auto"})
    wu._run_scan(job)
    unreachable.assert_called_once()  # NVD was tried, failed, and the scan went on with the local database.
    assert job.config["vulnerability_source_used"] == "offline" and job.config["vulnerability_source"] == "auto"
    assert job.hosts_list()[0]["vulns"][0]["data_source"] == "offline"
    web_checks.assert_called_once()
    assert job.hosts_list()[0].get("web_status") != "skipped_offline"
    assert notifications.call_count == 2  # webhook and email


@pytest.fixture
def filezilla_feeds(feed_server):
    """The local database holds a FileZilla client and a FileZilla Server CVE, both covering release 0.9.41.
    Request it before local_database, which downloads these feeds."""
    from tests.unit.test_searchvuln import _filezilla_records
    feeds = feed_server[0]
    feeds[min(feeds)] = _filezilla_records()
    return feed_server


def filezilla_observation():
    """Nmap's answer for FileZilla Server, with the CPEs its version detection reports."""
    result = MagicMock()
    result.all_hosts.return_value = ["192.168.1.10"]
    result.__getitem__.return_value = {"addresses": {"ipv4": "192.168.1.10"},
                                       "tcp": {21: {"state": "open", "name": "ftp", "product": "FileZilla ftpd",
                                                    "version": "0.9.41 beta",
                                                    "cpe": "cpe:/a:filezilla-project:filezilla_server:0.9.41",
                                                    "cpes": ["cpe:/a:filezilla-project:filezilla_server:0.9.41",
                                                             "cpe:/o:microsoft:windows"]}}}
    return result


def test_python_api_offline_scan_matches_nmaps_service_cpe(filezilla_feeds, local_database, monkeypatch):
    import autopwn_suite.api as api
    monkeypatch.setattr(api, "PortScanner", filezilla_observation)
    result = api.AutoScanner().scan("192.168.1.10", offline=True, vuln_db=local_database)
    assert list(result["192.168.1.10"]["vulns"]["FileZilla ftpd"]) == ["CVE-2009-0884"]  # not the client's


def test_cli_offline_scan_matches_nmaps_service_cpe(filezilla_feeds, local_database, monkeypatch):
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    stream = io.StringIO()
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=stream, width=200, **kwargs))
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--offline", "--vuln-db", str(local_database),
                                    "-t", "192.168.1.10", "-y", "--skip-discovery"])
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=filezilla_observation()))
    monkeypatch.setattr(autopwn, "AnalyseScanResults", lambda *a: [["192.168.1.10", 21, "ftp", "FileZilla ftpd", "0.9.41 beta"]])
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock())
    monkeypatch.setattr(autopwn, "_prepare_local_database", lambda *a: pytest.fail("Offline scan refreshed the database"))
    autopwn.main()
    assert "CVE-2009-0884" in stream.getvalue() and "CVE-2007-0315" not in stream.getvalue()


@pytest.fixture
def rapid_reset_feeds(feed_server):
    """The local database holds an nginx CVE whose description does not name nginx. Request it before
    local_database."""
    from tests.unit.test_vulnerability_db import RAPID_RESET, cpe_record
    feeds = feed_server[0]
    feeds[min(feeds)] = [cpe_record(*RAPID_RESET, versionEndExcluding="1.25.3")]
    return feed_server


def test_python_api_offline_scan_finds_the_cves_nmaps_cpe_lists_with_no_http(rapid_reset_feeds, local_database,
                                                                              monkeypatch):
    import autopwn_suite.api as api
    observation = MagicMock()
    observation.all_hosts.return_value = ["192.168.1.10"]
    observation.__getitem__.return_value = {"addresses": {"ipv4": "192.168.1.10"},
                                            "tcp": {80: {"state": "open", "name": "http", "product": "nginx",
                                                         "version": "1.18.0", "cpes": ["cpe:/a:igor_sysoev:nginx:1.18.0"]}}}
    monkeypatch.setattr(api, "PortScanner", lambda: observation)
    result = api.AutoScanner().scan("192.168.1.10", offline=True, vuln_db=local_database)
    assert list(result["192.168.1.10"]["vulns"]["nginx"]) == ["CVE-2023-44487"]


def test_web_offline_job_matches_nmaps_service_cpe(web, filezilla_feeds, local_database, monkeypatch):
    wu, _ = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=filezilla_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults",
                        lambda *a: [["192.168.1.10", 21, "ftp", "FileZilla ftpd", "0.9.41 beta", "tcp"]])
    monkeypatch.setattr(wu, "_notify", MagicMock())
    job = wu.ScanJob("offline", "192.168.1.10", {"target": "192.168.1.10", "skip_discovery": True,
                                                 "vulnerability_source": "offline"})
    wu._run_scan(job)
    assert [finding["cve"] for finding in job.hosts_list()[0]["vulns"]] == ["CVE-2009-0884"]


@pytest.fixture
def two_service_feeds(feed_server):
    """The local database holds the FileZilla records and an nginx CVE. Request it before local_database."""
    from tests.unit.test_searchvuln import _filezilla_records
    from tests.unit.test_vulnerability_db import RAPID_RESET, cpe_record
    feeds = feed_server[0]
    feeds[min(feeds)] = [*_filezilla_records(), cpe_record(*RAPID_RESET, versionEndExcluding="1.25.3")]
    return feed_server


def two_service_observation():
    """FileZilla Server on port 21 and nginx on port 80, which the local database searches at the same time."""
    result = filezilla_observation()
    host = result.__getitem__.return_value
    host["tcp"][80] = {"state": "open", "name": "http", "product": "nginx", "version": "1.18.0",
                       "cpes": ["cpe:/a:igor_sysoev:nginx:1.18.0"]}
    return result


def test_python_api_offline_scan_of_several_services_keeps_each_services_findings(two_service_feeds, local_database,
                                                                                  monkeypatch):
    import autopwn_suite.api as api
    monkeypatch.setattr(api, "PortScanner", two_service_observation)
    result = api.AutoScanner().scan("192.168.1.10", offline=True, vuln_db=local_database)
    assert {product: list(cves) for product, cves in result["192.168.1.10"]["vulns"].items()} == {
        "FileZilla ftpd": ["CVE-2009-0884"], "nginx": ["CVE-2023-44487"]}


def test_web_offline_job_of_several_services_reports_them_in_port_order(web, two_service_feeds, local_database,
                                                                         monkeypatch):
    wu, _ = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=two_service_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults",
                        lambda *a: [["192.168.1.10", 21, "ftp", "FileZilla ftpd", "0.9.41 beta", "tcp"],
                                    ["192.168.1.10", 80, "http", "nginx", "1.18.0", "tcp"]])
    monkeypatch.setattr(wu, "_notify", MagicMock())
    job = wu.ScanJob("offline", "192.168.1.10", {"target": "192.168.1.10", "skip_discovery": True,
                                                 "vulnerability_source": "offline"})
    wu._run_scan(job)
    assert [(finding["port"], finding["cve"]) for finding in job.hosts_list()[0]["vulns"]] == [
        (21, "CVE-2009-0884"), (80, "CVE-2023-44487")]
    assert job.hosts_list()[0]["lookup_status"] == "completed"


@pytest.mark.parametrize("config, cli_only, toggle, offline", [
    ({"vulnerability_source": "auto", "vulnerability_source_used": "offline"}, False, False, False),  # fallback only
    ({"vulnerability_source": "online", "vulnerability_source_used": "offline"}, False, False, False),
    ({"vulnerability_source": "offline", "vulnerability_source_used": "offline"}, False, False, True),  # chosen per job
    ({"vulnerability_source": "auto"}, True, False, True),  # --offline
    ({"vulnerability_source": "auto"}, False, True, True),  # the dashboard toggle
])
def test_notifications_follow_the_chosen_offline_mode(web, monkeypatch, config, cli_only, toggle, offline):
    wu, _ = web
    monkeypatch.setattr(wu, "_OFFLINE_ONLY", cli_only)
    wu._settings["offline_mode"] = toggle
    assert wu._notifications_offline(wu.ScanJob("job", "192.168.1.10", config)) is offline


@pytest.mark.parametrize("source, status", [("auto", 202), ("offline", 409)])
def test_poc_verification_follows_the_chosen_offline_mode_not_the_nvd_fallback(web, monkeypatch, source, status):
    """Verification replays requests to the scanned target, never to an online service; only a chosen offline mode blocks it."""
    from tests.unit.test_web_poc import sample
    wu, client = web
    monkeypatch.setattr(wu, "_web_verifications_running", 0)  # the mocked Thread never runs its decrement; monkeypatch restores the counter
    job = wu.ScanJob("job", "example.com", {"vulnerability_source": source, "vulnerability_source_used": "offline"})
    job.mark_done()
    job.add_web_finding("example.com", "http://example.com/", sample())
    wu._register_scan(job)
    monkeypatch.setattr(wu.threading, "Thread", MagicMock())  # accepted requests must not replay anything here
    assert client.post("/api/web/findings/job/finding/verify", json={}).status_code == status


def test_scan_thread_changes_the_job_config_only_under_the_job_lock(web, local_database, monkeypatch):
    """/api/scans copies the config under that lock; an unlocked insert could break its iteration."""
    import threading
    wu, _ = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults", lambda *a: [["192.168.1.10", 22, "ssh", "OpenSSH", "8.2p1", "tcp"]])
    monkeypatch.setattr(wu, "_notify", MagicMock())
    unlocked = []

    def held_by_this_thread():
        answer = []

        def probe():
            free = job._lock.acquire(blocking=False)
            if free:
                job._lock.release()
            answer.append(not free)

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        return answer[0]

    class Config(dict):
        def __setitem__(self, key, value):
            if not held_by_this_thread():
                unlocked.append(key)
            super().__setitem__(key, value)

    job = wu.ScanJob("offline", "192.168.1.10", Config(target="192.168.1.10", skip_discovery=True,
                                                       vulnerability_source="offline"))
    wu._run_scan(job)
    assert job.status == "completed" and job.config["vulnerability_database_updated_at"]
    assert unlocked == []


def test_missing_local_database_rejected_before_launch(web, monkeypatch):
    wu, client = web
    launch = MagicMock()
    monkeypatch.setattr(wu, "_launch_scan", launch)
    response = client.post("/api/scan/start", json={"target": "192.168.1.10", "vulnerability_source": "offline"})
    assert response.status_code == 409 and "unavailable" in response.json["error"]
    launch.assert_not_called()
    assert client.get("/api/vulnerability-database/download").status_code == 409


def test_server_offline_policy_blocks_downloads_and_test_notifications(web, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_OFFLINE_ONLY", True)
    thread = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", thread)
    for route in ("/api/vulnerability-database/update", "/api/settings/test_email", "/api/settings/test_webhook"):
        assert client.post(route).status_code == 409
    thread.assert_not_called()


@pytest.mark.parametrize("cli_only", [True, False])
def test_offline_dashboard_never_checks_for_or_applies_updates(web, monkeypatch, cli_only):
    from autopwn_suite import update_checker
    wu, client = web
    monkeypatch.setattr(wu, "__version__", "2.8.0", raising=False)  # set when the dashboard starts
    if cli_only:
        monkeypatch.setattr(wu, "_OFFLINE_ONLY", True)
    else:
        wu._settings["offline_mode"] = True
    monkeypatch.setattr("requests.sessions.Session.request", lambda *a, **k: pytest.fail("Offline update tried HTTP"))
    for name in ("check_for_updates", "apply_update"):
        monkeypatch.setattr(update_checker, name, lambda *a, **k: pytest.fail("Offline dashboard invoked " + name))
    for route in ("/api/update/check", "/api/update/apply"):
        response = client.post(route, json={"channel": "release"})
        assert response.status_code == 409
        assert response.json["code"] == "update_offline"
    assert client.get("/api/update").json["offline_only"] is True


def test_server_offline_policy_overrides_online_request(web, local_database, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_OFFLINE_ONLY", True)
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    launch = MagicMock(return_value=MagicMock(id="scan"))
    monkeypatch.setattr(wu, "_launch_scan", launch)
    assert client.post("/api/scan/start", json={"target": "192.168.1.10", "vulnerability_source": "online"}).status_code == 200
    assert launch.call_args.args[0]["vulnerability_source"] == "offline"


def test_database_update_requires_explicit_post_and_prevents_duplicate_jobs(web, monkeypatch):
    wu, client = web
    thread = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", thread)
    assert client.get("/api/vulnerability-database").status_code == 200
    thread.assert_not_called()
    assert client.post("/api/vulnerability-database/update").status_code == 202
    thread.assert_called_once()
    assert client.post("/api/vulnerability-database/update").status_code == 409


def test_update_error_is_reported_and_not_left_running(web, monkeypatch, caplog):
    wu, client = web
    monkeypatch.setattr(wu, "update_database", MagicMock(side_effect=OSError("private path details")))
    wu._database_update["running"] = True
    with caplog.at_level("DEBUG"):
        wu._update_vulnerability_database()
    status = client.get("/api/vulnerability-database").json
    assert not status["update"]["running"]
    assert "preserved" in status["update"]["error"]
    assert "private path" not in status["update"]["error"]
    # The server log carries the class of the exception, not its text (AUTOPWN-SA-2026-024).
    assert "update failed (OSError)" in caplog.text
    assert "private path" not in caplog.text and "Traceback" not in caplog.text


def test_update_that_cannot_start_logs_the_class_of_the_exception_only(web, monkeypatch, caplog):
    wu, client = web
    monkeypatch.setattr(wu.threading, "Thread", MagicMock(side_effect=RuntimeError("private path details")))
    with caplog.at_level("DEBUG"):
        response = client.post("/api/vulnerability-database/update")
    assert response.status_code == 500 and response.json["code"] == "db_update_start_failed"
    assert not wu._database_update["running"]
    assert "Could not start vulnerability database update (RuntimeError)" in caplog.text
    assert "private path" not in caplog.text and "Traceback" not in caplog.text


def test_update_blocked_by_a_running_scan_asks_to_stop_scans_not_to_check_the_connection(web, monkeypatch):
    from autopwn_suite.vulnerability_db import DatabaseInUse
    wu, client = web
    monkeypatch.setattr(wu, "update_database", MagicMock(side_effect=DatabaseInUse("private path details")))
    wu._database_update["running"] = True
    wu._update_vulnerability_database()
    status = client.get("/api/vulnerability-database").json
    assert not status["update"]["running"]
    error = status["update"]["error"]
    assert "running scan" in error and "read-only" in error and "preserved" in error
    assert "connection" not in error and "private path" not in error
    assert status["update"]["error_code"] == "db_in_use"  # the dashboard translates the code


@pytest.mark.parametrize("source", ["bogus", {}, [], None, True])
def test_invalid_source_is_rejected(web, source):
    _, client = web
    response = client.post("/api/scan/start", json={"target": "192.168.1.10", "vulnerability_source": source})
    assert response.status_code == 400


def test_profiles_retain_offline_source(web):
    _, client = web
    response = client.post("/api/profiles", json={"name": "Airgap", "vulnerability_source": "offline"})
    assert response.status_code == 201
    assert response.json["config"]["vulnerability_source"] == "offline"


def test_dashboard_offline_toggle_persists_and_blocks_remote_actions(web, monkeypatch):
    wu, client = web
    assert client.put("/api/settings", json={"offline_mode": True}).status_code == 200
    assert client.get("/api/settings").json["offline_mode"] is True
    wu._settings.clear()
    wu._load_settings()
    assert wu._offline_enabled()
    assert client.get("/api/vulnerability-database").json["offline_only"] is True
    for route in ("/api/vulnerability-database/update", "/api/settings/test_email", "/api/settings/test_webhook"):
        assert client.post(route).status_code == 409
    threads = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", threads)
    job = wu.ScanJob("online", "192.168.1.10", {"vulnerability_source": "online"})
    wu._notify(job)
    threads.assert_not_called()
    assert client.put("/api/settings", json={"offline_mode": False}).status_code == 200
    assert not client.get("/api/vulnerability-database").json["offline_only"]


def test_an_unreadable_settings_file_starts_offline(web):
    """AUTOPWN-SA-2026-022: the file may have had offline mode on, so remote actions stay blocked."""
    wu, client = web
    wu._SETTINGS_FILE.write_text('{"offline_mode": true, "webhook": "', encoding="utf-8")
    wu._load_settings()
    assert client.get("/api/settings").json["offline_mode"] is True
    for route in ("/api/vulnerability-database/update", "/api/settings/test_email", "/api/settings/test_webhook"):
        assert client.post(route).status_code == 409


def test_saving_settings_never_changes_the_settings_a_running_request_holds(web):
    """AUTOPWN-SA-2026-023: a save emptied the shared settings before refilling them, so a request reading them
    in between saw offline mode off. A save must publish a new dictionary and leave the one readers hold intact."""
    wu, client = web
    assert client.put("/api/settings", json={"offline_mode": True}).status_code == 200
    held = wu._settings
    snapshot = deepcopy(held)
    assert client.put("/api/settings", json={"update_auto_check": False}).status_code == 200
    assert held == snapshot and held["offline_mode"] is True
    assert wu._settings is not held
    assert wu._settings["offline_mode"] is True and wu._settings["update_auto_check"] is False
    assert wu._offline_enabled()


def test_dashboard_toggle_overrides_manual_and_scheduled_scan_sources(web, local_database, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    assert client.put("/api/settings", json={"offline_mode": True}).status_code == 200
    threads = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", threads)
    response = client.post("/api/scan/start", json={"target": "192.168.1.10", "vulnerability_source": "online"})
    assert response.status_code == 200
    assert wu._get_scan(response.json["scan_id"]).config["vulnerability_source"] == "offline"
    # The scheduler shares this launcher; the saved profile remains reusable online.
    profile_config = {"target": "192.168.1.10", "vulnerability_source": "online"}
    scheduled = wu._launch_scan(profile_config)
    assert scheduled.config["vulnerability_source"] == "offline"
    assert profile_config["vulnerability_source"] == "online"
    assert client.put("/api/settings", json={"offline_mode": False}).status_code == 200
    assert scheduled.config["vulnerability_source"] == "offline"


@pytest.mark.parametrize("value", ["true", 1, None, {}, []])
def test_dashboard_offline_toggle_requires_a_boolean(web, value):
    wu, client = web
    response = client.put("/api/settings", json={"offline_mode": value})
    assert response.status_code == 400
    assert not wu._offline_enabled()


def test_dashboard_cannot_override_cli_offline_mode(web, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_OFFLINE_ONLY", True)
    assert client.put("/api/settings", json={"offline_mode": False}).status_code == 200
    status = client.get("/api/vulnerability-database").json
    assert status["offline_only"] and status["offline_locked"]
    assert client.post("/api/vulnerability-database/update").status_code == 409


def test_switching_offline_waits_for_active_online_work(web):
    wu, client = web
    wu._database_update["running"] = True
    response = client.put("/api/settings", json={"offline_mode": True})
    assert response.status_code == 409 and "update to finish" in response.json["error"]
    assert not wu._offline_enabled()
    wu._database_update["running"] = False
    wu._scans["busy"] = wu.ScanJob("busy", "192.168.1.10", {"vulnerability_source": "auto"})
    response = client.put("/api/settings", json={"offline_mode": True})
    assert response.status_code == 409 and "online scans" in response.json["error"]
    assert not wu._offline_enabled()
    wu._scans["busy"].mark_done()
    assert client.put("/api/settings", json={"offline_mode": True}).status_code == 200


def test_failed_toggle_save_does_not_change_runtime_policy(web, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_write_json", MagicMock(side_effect=OSError("disk full")))
    with pytest.raises(OSError):
        client.put("/api/settings", json={"offline_mode": True})
    assert not wu._offline_enabled()


def test_the_dashboard_reports_a_mirror_without_the_cpe_index(web, local_database, monkeypatch):
    from tests.unit.test_vulnerability_db import drop_cpe_index
    wu, client = web
    monkeypatch.setattr(wu, "_VULNERABILITY_DB", local_database)
    drop_cpe_index(local_database)
    status = client.get("/api/vulnerability-database").json
    assert status["ready"] is True
    assert status["update_recommended"] is True and status["update_reason"] == "missing_cpe_index"


@pytest.mark.parametrize("source, report_sent", [("auto", True), ("offline", False)])
def test_cli_keeps_the_recorded_output_when_nmap_fails_on_a_later_host(
        local_database, tmp_path, monkeypatch, capsys, source, report_sent):
    """PortScan ended the run with SystemExit, which skipped the handler that saves the output of the hosts
    scanned before the failure. Every target was attempted, so the output is also reported, except offline."""
    from rich.console import Console

    import autopwn_suite.cli as autopwn
    from autopwn_suite.scanner import PortScanFailed
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("192.0.2.10\n192.0.2.11\n", encoding="utf-8")
    monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)  # -y sets it; restored afterwards.
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr("sys.argv", ["autopwn.py", "--vuln-source", source, "--vuln-db", str(local_database),
                                    "-hf", str(hosts), "-y", "--skip-discovery", "--api", "unused",
                                    "--report", "webhook", "--report-webhook", "https://hooks.example.test/h"])
    monkeypatch.setattr(autopwn, "_prepare_local_database", lambda *a: None)
    monkeypatch.setattr(autopwn, "UserConfirmation", lambda args: (True, False, False))  # ports only
    # pytest's own log handlers keep Logger from writing to the console that is recorded.
    monkeypatch.setattr(autopwn, "Logger", lambda console: MagicMock(logger=lambda level, text: console.print(text)))
    posted = []
    monkeypatch.setattr("autopwn_suite.report.post", lambda url, files, **kwargs: (
        posted.append(files["payload"].read()), MagicMock(status_code=200))[1])
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(side_effect=[nmap_observation(), PortScanFailed("Error: Nmap scan failed")]))
    monkeypatch.setattr(autopwn, "AnalyseScanResults", lambda *a: [["192.0.2.10", 22, "ssh", "OpenSSH", "8.2p1"]])
    monkeypatch.setattr(autopwn, "WebScan", lambda: False)
    monkeypatch.setattr(autopwn, "SaveOutput", MagicMock())

    with pytest.raises(SystemExit) as stopped:
        autopwn.main()

    assert stopped.value.code == "Port scan failed for 192.0.2.11."
    assert capsys.readouterr().err == "Error: Nmap scan failed\n"
    assert autopwn.PortScan.call_count == 2
    autopwn.SaveOutput.assert_called_once()
    saved = autopwn.SaveOutput.call_args.args[0].export_text()
    assert len(posted) == int(report_sent)
    for output in (saved, *posted):
        # The failed target is named; Nmap's own error text is only on stderr, and no scan ended early.
        assert "Port scan failed for 192.0.2.11." in output
        assert "Nmap scan failed" not in output and "did not finish" not in output



def database_state(**values):
    return {"ready": True, "updated_at": "2026-11-01T00:00:00+00:00", "fresh": True, "refresh_due": False,
            "error": None, **values}


def test_cli_auto_scan_refreshes_a_day_old_database_before_scanning(monkeypatch):
    import autopwn_suite.cli as autopwn
    update = MagicMock(return_value=database_state())
    monkeypatch.setattr(autopwn, "database_status", lambda path: database_state(refresh_due=True))
    monkeypatch.setattr(autopwn, "update_database", update)
    log = MagicMock()
    autopwn._prepare_local_database("db.sqlite3", MagicMock(), log)
    assert update.call_args.args[0] == "db.sqlite3"
    log.logger.assert_not_called()


def test_cli_auto_scan_without_a_database_recommends_one_and_downloads_nothing(monkeypatch):
    import autopwn_suite.cli as autopwn
    monkeypatch.setattr(autopwn, "database_status", lambda path: database_state(ready=False, fresh=False))
    monkeypatch.setattr(autopwn, "update_database", lambda *a, **k: pytest.fail("Downloaded a database unasked"))
    log = MagicMock()
    autopwn._prepare_local_database(None, MagicMock(), log)
    level, message = log.logger.call_args.args
    assert level == "info" and "--update-vuln-db" in message


def test_cli_failed_refresh_keeps_the_database_and_says_auto_will_search_nvd(monkeypatch):
    import autopwn_suite.cli as autopwn
    monkeypatch.setattr(autopwn, "database_status", lambda path: database_state(fresh=False, refresh_due=True))
    monkeypatch.setattr(autopwn, "update_database", MagicMock(side_effect=OSError("private path details")))
    log = MagicMock()
    autopwn._prepare_local_database(None, MagicMock(), log)
    messages = [call.args[1] for call in log.logger.call_args_list]
    assert [call.args[0] for call in log.logger.call_args_list] == ["warning", "warning"]
    assert "could not be refreshed" in messages[0] and "more than 7 days" in messages[1]
    assert not any("private path" in message for message in messages)


def test_dashboard_refreshes_a_day_old_database_at_most_once_an_hour(web, monkeypatch):
    wu, _ = web
    monkeypatch.setattr(wu, "_database_refresh_tried", None)
    monkeypatch.setattr(wu, "database_status", lambda path: database_state(refresh_due=True))
    start = MagicMock(return_value=None)
    monkeypatch.setattr(wu, "_start_database_update", start)
    wu._refresh_database_if_due()
    wu._refresh_database_if_due()
    start.assert_called_once()
    monkeypatch.setattr(wu, "_database_refresh_tried", wu._database_refresh_tried - timedelta(hours=1))
    wu._refresh_database_if_due()
    assert start.call_count == 2


@pytest.mark.parametrize("blocker", ["setting_off", "offline_mode", "offline_only", "scan_running", "fresh", "missing"])
def test_dashboard_does_not_refresh_the_database_automatically_when(web, monkeypatch, blocker):
    """Never offline, never while a scan runs (its reader blocks the replace on Windows), never a first download."""
    wu, _ = web
    monkeypatch.setattr(wu, "_database_refresh_tried", None)
    status = {"fresh": database_state(), "missing": database_state(ready=False, fresh=False)}.get(
        blocker, database_state(refresh_due=True))
    monkeypatch.setattr(wu, "database_status", lambda path: status)
    if blocker == "setting_off":
        monkeypatch.setattr(wu, "_settings", {"vulnerability_db_auto_update": False})
    elif blocker == "offline_mode":
        monkeypatch.setattr(wu, "_settings", {"offline_mode": True})
    elif blocker == "offline_only":
        monkeypatch.setattr(wu, "_OFFLINE_ONLY", True)
    elif blocker == "scan_running":
        monkeypatch.setattr(wu, "_scans", {"scan": SimpleNamespace(status="running")})
    thread = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", thread)
    wu._refresh_database_if_due()
    thread.assert_not_called()
    assert not wu._database_update["running"]


def test_dashboard_automatic_refresh_runs_the_same_update_as_the_button(web, monkeypatch):
    wu, client = web
    monkeypatch.setattr(wu, "_database_refresh_tried", None)
    monkeypatch.setattr(wu, "database_status", lambda path: database_state(refresh_due=True))
    thread = MagicMock()
    monkeypatch.setattr(wu.threading, "Thread", thread)
    wu._refresh_database_if_due()
    assert thread.call_args.kwargs["target"] is wu._update_vulnerability_database
    assert wu._database_update["running"]


def test_dashboard_automatic_database_update_setting_is_saved_and_reported(web):
    wu, client = web
    assert client.get("/api/vulnerability-database").json["auto_update"] is True
    response = client.put("/api/settings", json={"vulnerability_db_auto_update": "no"})
    assert response.status_code == 400 and response.json["code"] == "invalid_vulnerability_db_auto_update_type"
    assert client.put("/api/settings", json={"vulnerability_db_auto_update": False}).status_code == 200
    assert client.get("/api/vulnerability-database").json["auto_update"] is False


@pytest.mark.parametrize("source, ready, tip", [("auto", False, True), ("auto", True, False), ("online", False, False)])
def test_dashboard_auto_scan_without_a_local_database_recommends_downloading_it(web, monkeypatch, source, ready, tip):
    """A recommendation in the scan log only: nothing is downloaded, and online scans are not told."""
    wu, _ = web
    monkeypatch.setattr(wu, "database_status", lambda path: database_state(ready=ready, fresh=False))
    monkeypatch.setattr(wu, "update_database", lambda *a, **k: pytest.fail("Downloaded a database unasked"))
    monkeypatch.setattr(wu.shutil, "which", lambda name: "nmap")
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(scanner, "AnalyseScanResults", lambda *a: [])
    monkeypatch.setattr(wu, "_notify", MagicMock())
    lines = []
    monkeypatch.setattr(wu, "_log", lambda job, message, level="info": lines.append(message))
    job = wu.ScanJob("tip", "192.168.1.10", {"target": "192.168.1.10", "skip_discovery": True,
                                             "vulnerability_source": source})
    wu._run_scan(job)
    tips = [line for line in lines if line.startswith("[*] Tip: there is no local NVD database")]
    assert len(tips) == (1 if tip else 0)
