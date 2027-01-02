# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Hosts a scan leaves out: the list itself, the Nmap runs, and the targets that no Nmap run filters."""
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from autopwn_suite import exclusions, nmap_progress, scanner
from autopwn_suite.cli import StartScanning
from autopwn_suite.exclusions import is_excluded, parse_exclusions
from autopwn_suite.utils import InitArgsConf, InitArgsExclude, NoHostsFound, ScanMode, ScanType

NAMES = {"db.example.test": "192.0.2.7", "alias.example.test": "192.0.2.7", "www.example.test": "192.0.2.80"}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    def resolve(host, _port):
        if host not in NAMES:
            raise OSError("unknown name")
        return [(None, None, None, "", (NAMES[host], 0))]
    monkeypatch.setattr(exclusions, "getaddrinfo", resolve)


def test_entries_are_separated_by_commas_and_blanks():
    text = "192.0.2.1, 192.0.2.0/28\n10.0.0-3.* 2001:db8::/64 db.example.test,192.0.2.1"
    assert parse_exclusions(text) == ["192.0.2.1", "192.0.2.0/28", "10.0.0-3.*", "2001:db8::/64", "db.example.test"]
    assert parse_exclusions(" , ") == []


@pytest.mark.parametrize("entry", [
    "-iL", "--script=x", "192.0.2.256", "192.0.2", "192.0.2.1.5", "192.0.2.9-3", "192.0.2.1-", "192.0.2.0/33",
    "192.0.2.010", "192.0.2.00", "192.0.2.01-5", "192.0.2.1-010", "192.0.2.010/29",
    "2001:db8::/200", "2001:db8:::1", "host/24", "a b;c", "http://192.0.2.1", "192.0.2.1:80", "ünlü"])
def test_an_entry_that_cannot_be_applied_as_written_is_refused(entry):
    with pytest.raises(ValueError):
        parse_exclusions(f"192.0.2.1, {entry}")


@pytest.mark.parametrize("host,expected", [
    ("192.0.2.1", True), ("192.0.2.2", False), ("192.0.2.33", True), ("10.0.3.200", True), ("10.0.4.1", False),
    ("2001:db8::5", True), ("2001:db9::5", False), ("DB.example.test.", True), ("192.0.2.7", True),
    ("alias.example.test", True), ("www.example.test", False), ("unknown.example.test", False),
    ("http://192.0.2.7/", True), ("https://192.0.2.7:8443/app", True), ("192.0.2.7:8080", True),
    ("http://db.example.test:8080/login", True), ("db.example.test:8080", True),
    ("http://[2001:db8::5]:8080/", True), ("[2001:db8::5]:8080", True),
    ("http://www.example.test/", False), ("www.example.test:8080", False),
    ("192.0.2.0/24", False), ("2001:db8::/64", False), ("192.0.2.1-5", False)])
def test_a_single_host_is_matched_by_text_and_address(host, expected):
    exclude = parse_exclusions("192.0.2.1 192.0.2.32/28 10.0.0-3.* 2001:db8::/64 db.example.test")
    assert is_excluded(host, exclude) is expected
    assert is_excluded(host, []) is False


@pytest.fixture
def commands(monkeypatch):
    """Every Nmap command line, with an empty result."""
    started = []

    def spawn(command, **_options):
        started.append(command)
        raise RuntimeError("not started")

    monkeypatch.setattr(nmap_progress.subprocess, "Popen", spawn)
    monkeypatch.setattr("autopwn_suite.nmap_backend.shutil.which", lambda _name: "nmap")
    return started


@pytest.mark.parametrize("progress", [None, lambda *_args: None])
@pytest.mark.parametrize("scan", [scanner.TestPing, scanner.TestArp])
def test_discovery_hands_the_list_to_nmap(commands, scan, progress):
    with pytest.raises(RuntimeError):
        scan("192.0.2.0/24", progress=progress, exclude=["192.0.2.7", "db.example.test"])
    assert commands[0][-2:] == ["--exclude", "192.0.2.7,db.example.test"]


@pytest.mark.parametrize("progress", [None, lambda *_args: None])
def test_the_port_scan_hands_the_list_to_nmap(commands, progress):
    with pytest.raises(scanner.PortScanFailed):
        scanner.PortScan("192.0.2.0/24", MagicMock(), customflags="-p 80", progress=progress, exclude=["192.0.2.7"])
    assert commands[0][-2:] == ["--exclude", "192.0.2.7"]


@pytest.mark.parametrize("root", [True, False])
def test_noise_leaves_the_hosts_out_of_its_discovery(commands, monkeypatch, root):
    monkeypatch.setattr(scanner, "is_root", lambda: root)
    with pytest.raises(RuntimeError):
        scanner.NoiseScan("192.0.2.0/24", MagicMock(), MagicMock(), ScanType.ARP, exclude=["192.0.2.7"])
    assert commands and all(command[-2:] == ["--exclude", "192.0.2.7"] for command in commands)


@pytest.mark.parametrize("flags", ["--exclude 192.0.2.9", "--exclude=192.0.2.9", "--excludefile list"])
def test_a_second_list_in_the_nmap_flags_is_refused(flags):
    # Nmap uses only the last one, so either list would silently lose its hosts.
    with pytest.raises(ValueError):
        nmap_progress.check_flags(flags, ["192.0.2.7"])
    assert nmap_progress.check_flags(flags)


def _args(**values):
    return SimpleNamespace(**{"exclude": None, "exclude_file": None, **values})


def test_the_option_and_the_file_are_added_up(tmp_path):
    listed = tmp_path / "exclude.txt"
    listed.write_text("# production\n192.0.2.7  # database\n\n192.0.2.32/28 db.example.test\n", encoding="utf-8")
    assert InitArgsExclude(_args(exclude="192.0.2.1", exclude_file=str(listed)), MagicMock()) == [
        "192.0.2.1", "192.0.2.7", "192.0.2.32/28", "db.example.test"]
    assert InitArgsExclude(_args(), MagicMock()) == []


def test_a_list_that_cannot_be_used_ends_the_run(tmp_path):
    with pytest.raises(SystemExit):
        InitArgsExclude(_args(exclude_file=str(tmp_path / "missing.txt")), MagicMock())
    with pytest.raises(SystemExit, match="192.0.2.300"):
        InitArgsExclude(_args(exclude="192.0.2.300"), MagicMock())


def test_the_daemon_configuration_has_both_options(tmp_path):
    config = tmp_path / "daemon.conf"
    config.write_text("[AUTOPWN]\nexclude = 192.0.2.1\nexcludefile = /etc/exclude.txt\n", encoding="utf-8")
    args = _args(config=str(config), typed_flags=frozenset())
    InitArgsConf(args, MagicMock())
    assert (args.exclude, args.exclude_file) == ("192.0.2.1", "/etc/exclude.txt")


@patch("autopwn_suite.cli.check_nmap")
@patch("autopwn_suite.cli.webvuln")
@patch("autopwn_suite.cli.WebScan", return_value=True)
@patch("autopwn_suite.cli.UserConfirmation", return_value=(False, False, False))
def test_web_checks_without_discovery_skip_an_excluded_host(_confirm, _web, webvuln, _nmap):
    args = MagicMock(skip_discovery=True, nmap_flags="", offline=False, vulnerability_source="online")

    def scan(targets):
        StartScanning(args, targets, ScanType.Ping, ScanMode.Normal, None, MagicMock(), MagicMock(), MagicMock(),
                      exclude=["db.example.test"])

    scan(["192.0.2.7", "http://192.0.2.7/", "192.0.2.7:8080", "www.example.test"])
    assert webvuln.call_args_list and all("www.example.test" in call.args[0] for call in webvuln.call_args_list)
    webvuln.reset_mock()
    # Without a port scan, a CIDR network or range must not be sent to web checks as a URL path (e.g. http://192.0.2.7/24/).
    scan(["192.0.2.7/24", "192.0.2.7/32", "192.0.2.1-5"])
    assert not webvuln.called
    for blocked in ("alias.example.test", "http://192.0.2.7/", "192.0.2.7:8080"):
        with pytest.raises(NoHostsFound):
            scan(blocked)


# ── Dashboard ────────────────────────────────────────────────────────────────

@pytest.fixture
def wu(monkeypatch, tmp_path):
    from autopwn_suite import web_ui
    monkeypatch.setattr(web_ui, "_PROFILES_FILE", tmp_path / "profiles.json")
    monkeypatch.setattr(web_ui, "_SCHEDULES_FILE", tmp_path / "schedules.json")
    for name in ("_profiles", "_schedules", "_schedule_jobs", "_schedule_last_run"):
        monkeypatch.setattr(web_ui, name, {})
    return web_ui


def test_a_profile_keeps_the_list_and_refuses_an_invalid_one(wu):
    assert wu._profile_config({})["exclude"] == ""
    assert wu._profile_config({"exclude": "192.0.2.7 192.0.2.32/28"})["exclude"] == "192.0.2.7, 192.0.2.32/28"
    for value in ("--script x", "192.0.2.300", 5, None, "192.0.2.1," * 1000):
        with pytest.raises(ValueError) as refused:
            wu._profile_config({"exclude": value})
        assert wu._refusal_body(refused.value, "generic", "generic")["code"] == "invalid_exclusions"


def test_a_schedule_adds_to_the_list_of_its_profile(wu, monkeypatch):
    wu._profiles["p"] = {"id": "p", "config": wu._profile_config({"exclude": "192.0.2.7", "scan_vulns": False})}
    schedule = {"id": "s", **wu._schedule_data({"name": "n", "target": "192.0.2.0/24", "profile_id": "p",
                                                "exclude": "192.0.2.9"})}
    wu._schedules["s"] = schedule
    monkeypatch.setattr(wu, "_should_fire", lambda _schedule: True)
    monkeypatch.setattr(wu, "_refresh_database_if_due", lambda: None)
    monkeypatch.setattr(wu, "_scheduler_update_hold", lambda: None)
    launched = []

    def launch(config):
        launched.append(config)
        raise KeyboardInterrupt  # ends the loop

    monkeypatch.setattr(wu, "_launch_scan", launch)
    with pytest.raises(KeyboardInterrupt):
        wu._scheduler_loop()
    assert launched[0]["exclude"] == "192.0.2.7, 192.0.2.9"


@pytest.mark.parametrize("config", [
    {"target": "http://db.example.test/app?id=1", "scan_web": True, "scan_ports": False},
    {"target": "192.0.2.7", "skip_discovery": True}])
def test_a_dashboard_scan_of_an_excluded_host_sends_nothing(wu, config):
    job = wu.ScanJob("id1", config["target"], {"scan_vulns": False, **config, "exclude": "alias.example.test"})
    with patch("shutil.which", return_value="/usr/bin/nmap"), patch.object(wu, "_run_host_web") as web, \
         patch("autopwn_suite.scanner.PortScan") as ports:
        wu._run_scan(job)
    assert (web.called, ports.called, job.status, job.hosts_list()) == (False, False, "completed", [])


def test_a_dashboard_scan_hands_the_list_to_discovery_and_port_scan(wu):
    config = {"target": "192.0.2.0/24", "scan_vulns": False, "exclude": "192.0.2.7, 192.0.2.9"}
    job = wu.ScanJob("id1", config["target"], config)
    with patch("shutil.which", return_value="/usr/bin/nmap"), \
         patch("autopwn_suite.scanner.DiscoverHosts", return_value=["192.0.2.1"]) as discover, \
         patch("autopwn_suite.scanner.PortScan", side_effect=RuntimeError) as ports:
        wu._run_scan(job)
    assert discover.call_args.kwargs["exclude"] == ports.call_args.kwargs["exclude"] == ["192.0.2.7", "192.0.2.9"]
    assert json.loads(json.dumps(job.to_full_dict()))["config"]["exclude"] == "192.0.2.7, 192.0.2.9"
