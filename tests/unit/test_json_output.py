# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""`--output-type json` saves a CLI or daemon scan in the structure of the dashboard's scan export."""
import io
import json
from unittest.mock import MagicMock

import pytest
from rich.console import Console

import autopwn_suite.cli as autopwn
from autopwn_suite import web_ui
from autopwn_suite.nist_search import Vulnerability
from autopwn_suite.scanner import PortScanFailed
from tests.unit.test_offline_scans import feed_server as feed_server  # Shared pytest fixtures.
from tests.unit.test_offline_scans import local_database as local_database
from tests.unit.test_offline_scans import nmap_observation

HOST = "192.168.1.10"  # the host of nmap_observation


@pytest.fixture
def scan(tmp_path, monkeypatch):
    """Run main() with a fake Nmap and return the JSON or SARIF report it saved."""
    monkeypatch.setattr("autopwn_suite.utils.DontAskForConfirmation", False)  # -y sets it; restored afterwards.
    monkeypatch.setattr(autopwn, "Console", lambda **kwargs: Console(file=io.StringIO(), **kwargs))
    monkeypatch.setattr(autopwn, "check_nmap", MagicMock())
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=nmap_observation()))
    monkeypatch.setattr(autopwn, "webvuln", MagicMock())
    monkeypatch.setattr(autopwn, "_prepare_local_database", lambda *a: None)
    monkeypatch.setattr(autopwn, "InitializeReport", MagicMock())
    monkeypatch.setattr(autopwn, "sleep", MagicMock())

    def run(*argv, exits=False):
        report = tmp_path / "report"
        monkeypatch.setattr("sys.argv", ["autopwn.py", "-y", "--skip-discovery", "-sed", "-o", str(report), *argv])
        if exits:
            with pytest.raises(SystemExit):
                autopwn.main()
        else:
            autopwn.main()
        saved, = tmp_path.glob("report.*")
        return json.loads(saved.read_text(encoding="utf-8"))
    return run


def test_a_cli_scan_saves_the_structure_of_the_dashboard_export(scan, local_database):
    result = scan("-ot", "json", "-t", HOST, "--offline", "--vuln-db", str(local_database))

    assert result.keys() == web_ui.ScanJob("id", HOST, {}).to_full_dict().keys()
    assert (result["target"], result["status"], result["error"]) == (HOST, "completed", "")
    assert result["finished_at"] >= result["started_at"]
    assert result["can_resume"] is False
    host, = result["hosts"]
    assert (host["ip"], host["scan_status"], host["lookup_status"]) == (HOST, "completed", "completed")
    port = next(row for row in host["ports"] if row["product"] == "OpenSSH")
    assert (port["port"], port["protocol"]) == (22, "tcp")
    cve = next(row for row in port["vulnerabilities"] if row["cve"] == "CVE-2025-1234")
    assert cve["data_source"] == "offline" and cve["description"]


def test_a_daemon_scan_saves_json_when_its_config_says_so(scan, local_database, tmp_path):
    config = tmp_path / "autopwn-daemon.conf"
    config.write_text(f"[AUTOPWN]\nscan_interval = 60\ntarget = {HOST}\noffline = true\nvuln_db = {local_database}\n"
                      "output_type = json\n", encoding="utf-8")
    result = scan("-c", str(config))
    assert result["target"] == HOST and result["status"] == "completed"
    autopwn.sleep.assert_called_once_with(60)


@pytest.mark.parametrize("userinfo", ["", "us3r-ZQ:pw-ZQ@"])
def test_the_target_of_a_web_scan_is_redacted_everywhere(scan, monkeypatch, userinfo):
    """The real web check runs against a closed loopback port, so its coverage note names the target too."""
    from autopwn_suite.web.webvuln import webvuln
    monkeypatch.setattr(autopwn, "webvuln", webvuln)
    monkeypatch.setattr(autopwn, "UserConfirmation", lambda args: (False, False, False))
    result = scan("-ot", "json", "--api", "k3y-ZQ", "-t", f"http://{userinfo}127.0.0.1:9/app?nick=val-ZQ#frag-ZQ")

    assert "ZQ" not in json.dumps(result)
    shown = "http://127.0.0.1:9/app?nick=REDACTED"
    assert result["target"] == result["config"]["target"] == result["hosts"][0]["ip"] == shown
    assert result["web_coverage"][0]["endpoint"] == shown
    if not userinfo:  # web checks refuse a target with credentials before the first request
        assert shown in result["web_coverage"][0]["issues"][0]
        assert result["status"] == result["hosts"][0]["scan_status"] == "partial"


def test_each_target_of_a_host_file_is_redacted_on_its_own(scan, monkeypatch, tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("http://a.test/?x=val-ZQ\nb.test\n", encoding="utf-8")
    monkeypatch.setattr(autopwn, "UserConfirmation", lambda args: (False, False, False))
    result = scan("-ot", "json", "--api", "unused", "-hf", str(hosts))
    assert result["target"] == "http://a.test/?x=REDACTED, b.test"
    assert result["config"]["target"] == ["http://a.test/?x=REDACTED", "b.test"]
    assert [host["ip"] for host in result["hosts"]] == ["http://a.test/?x=REDACTED", "b.test"]


def test_web_findings_and_coverage_are_saved(scan, monkeypatch):
    def web(endpoint, log, console, *, on_finding, on_complete):
        on_finding({"id": "f1", "type": "CORS", "url": endpoint})
        on_complete({"status": "completed", "requests": 1, "issues": [], "target": endpoint})
    monkeypatch.setattr(autopwn, "webvuln", web)
    monkeypatch.setattr(autopwn, "UserConfirmation", lambda args: (False, False, False))
    result = scan("-ot", "json", "--api", "unused", "-t", "a.test")
    finding, = result["web_findings"]
    assert (finding["id"], finding["host"], finding["endpoint"]) == ("f1", "a.test", "a.test")
    assert result["web_finding_count"] == 1
    assert result["status"] == result["web_coverage"][0]["status"] == "completed"


def test_a_host_that_timed_out_makes_the_result_partial(scan, local_database):
    autopwn.PortScan.return_value[HOST]["timedout"] = "true"
    result = scan("-ot", "json", "-t", HOST, "--offline", "--vuln-db", str(local_database))
    assert result["status"] == result["hosts"][0]["scan_status"] == "partial"


def test_a_target_without_an_observation_is_listed(scan, local_database):
    autopwn.PortScan.return_value = MagicMock(all_hosts=lambda: [], __getitem__=MagicMock(side_effect=KeyError))
    result = scan("-ot", "json", "-t", HOST, "--offline", "--vuln-db", str(local_database))
    assert result["status"] == "partial"
    assert [(host["ip"], host["scan_status"]) for host in result["hosts"]] == [(HOST, "not_observed")]


def test_a_scan_that_fails_saves_what_it_recorded_without_the_exception_text(scan, tmp_path, monkeypatch):
    monkeypatch.setattr("autopwn_suite.nist_search.searchCVE", MagicMock(side_effect=RuntimeError("HTTP 429 for key-ZQ")))
    result = scan("-ot", "json", "-t", HOST, "--api", "key-ZQ", "--vuln-db", str(tmp_path / "missing.sqlite3"), exits=True)
    assert result["status"] == "error" and result["error"].startswith("Scan aborted (")
    assert [port["port"] for port in result["hosts"][0]["ports"]] and result["hosts"][0]["lookup_status"] == "partial"
    assert "ZQ" not in json.dumps(result)


def test_a_target_nmap_could_not_scan_leaves_the_records_of_the_others_complete(scan, local_database, tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(f"192.0.2.10\n{HOST}\n", encoding="utf-8")
    autopwn.PortScan.side_effect = [PortScanFailed("Error: Nmap failed ZQ"), nmap_observation()]
    result = scan("-ot", "json", "-hf", str(hosts), "--offline", "--vuln-db", str(local_database), exits=True)

    assert [(host["ip"], host["scan_status"], host["lookup_status"]) for host in result["hosts"]] == [
        ("192.0.2.10", "error", "not_run"), (HOST, "completed", "completed")]
    assert result["vuln_count"] and result["port_count"]
    assert (result["status"], result["error"]) == ("error", "Port scan failed for one or more targets")
    assert "ZQ" not in json.dumps(result)


def test_a_host_listed_twice_keeps_the_result_of_its_later_scan(scan, local_database, tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(f"{HOST}\n{HOST}\n", encoding="utf-8")
    autopwn.PortScan.side_effect = [PortScanFailed("Error: Nmap failed"), nmap_observation()]
    result = scan("-ot", "json", "-hf", str(hosts), "--offline", "--vuln-db", str(local_database), exits=True)

    host, = result["hosts"]
    assert (host["scan_status"], host["lookup_status"], result["status"]) == ("completed", "completed", "error")


@pytest.fixture
def two_services(monkeypatch):
    """Two services with one CVE each. `fail` raises in place of the second service's result."""
    observed = nmap_observation()
    observed[HOST]["tcp"][8080] = {**observed[HOST]["tcp"][22], "product": "nginx", "version": "1.18.0", "cpes": []}
    monkeypatch.setattr(autopwn, "PortScan", MagicMock(return_value=observed))

    def use(fail=None):
        def find(keyword, *args):
            if fail is not None and "nginx" in keyword:
                raise fail
            return [Vulnerability(title=keyword, CVEID="CVE-" + keyword.split()[0], description="d", severity="HIGH",
                                  severity_score=7.5, details_url="", exploitability=1.0)]
        monkeypatch.setattr("autopwn_suite.searchvuln.FindVulnerabilities", find)
    return use


def test_a_host_scanned_twice_lists_each_cve_once(scan, two_services, tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(f"{HOST}\n{HOST}\n", encoding="utf-8")
    two_services()
    result = scan("-ot", "json", "--api", "unused", "-hf", str(hosts))
    assert autopwn.PortScan.call_count == 2
    assert result["vuln_count"] == 2 and result["status"] == "completed"
    assert sorted(cve["cve"] for port in result["hosts"][0]["ports"] for cve in port["vulnerabilities"]) == [
        "CVE-OpenSSH", "CVE-nginx"]


def test_a_lookup_skipped_with_ctrl_c_is_partial(scan, two_services):
    two_services(fail=KeyboardInterrupt())
    result = scan("-ot", "json", "--api", "unused", "-t", HOST)
    assert result["status"] == result["hosts"][0]["lookup_status"] == "partial"
    assert result["vuln_count"] == 1


def test_a_local_lookup_skipped_with_ctrl_c_is_partial(scan, two_services, local_database, monkeypatch):
    """A local lookup runs on a worker thread, so the interrupt reaches SearchSploits instead of SearchKeyword."""
    two_services()

    def interrupted(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr("autopwn_suite.searchvuln.each_lookup", lambda lookup, function, items, log: [interrupted for _ in items])
    result = scan("-ot", "json", "-t", HOST, "--offline", "--vuln-db", str(local_database))
    assert result["status"] == result["hosts"][0]["lookup_status"] == "partial"


def test_a_lookup_that_fails_partway_is_partial(scan, two_services):
    two_services(fail=RuntimeError("second"))
    result = scan("-ot", "json", "--api", "unused", "-t", HOST, exits=True)
    assert result["status"] == "error" and result["vuln_count"] == 1
    assert result["hosts"][0]["lookup_status"] == "partial"
