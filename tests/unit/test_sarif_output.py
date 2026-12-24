# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""`--output-type sarif` saves the findings of a CLI or daemon scan as a SARIF 2.1.0 log.

The OASIS schema is not vendored (110 KB, under the OASIS IPR policy) and no JSON Schema validator is a dependency, so
`check_structure` asserts the parts of it that this report uses."""
import json
import re
from datetime import datetime
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest

import autopwn_suite.cli as autopwn
from autopwn_suite import __version__
from autopwn_suite.json_report import CliScanJob
from autopwn_suite.sarif_report import sarif_log
from autopwn_suite.web.boolean_sqli import BooleanSQLIScanner
from autopwn_suite.web.dirbust import dirbust
from autopwn_suite.web.findings import finding
from autopwn_suite.web.http import ProbeClient
from autopwn_suite.web.probes import check_redirects
from autopwn_suite.web.runtime import ScanContext
from autopwn_suite.web.xss import XSSScanner
from tests.unit.test_json_output import HOST
from tests.unit.test_json_output import scan as scan  # Shared pytest fixtures.
from tests.unit.test_json_output import two_services as two_services
from tests.unit.test_offline_scans import feed_server as feed_server
from tests.unit.test_offline_scans import local_database as local_database


def check_structure(log):
    """Assert what SARIF 2.1.0 and GitHub code scanning require, and return the run."""
    assert log.keys() == {"$schema", "version", "runs"}
    assert log["version"] == "2.1.0" and log["$schema"].endswith("/sarif-schema-2.1.0.json")
    run, = log["runs"]
    assert run.keys() == {"tool", "invocations", "results", "properties"}
    driver = run["tool"]["driver"]
    assert (driver["name"], driver["version"]) == ("AutoPWN Suite", __version__)
    assert urlsplit(driver["informationUri"]).scheme == "https"
    rules = driver["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    for rule in rules:
        assert rule.keys() <= {"id", "shortDescription", "fullDescription", "help", "helpUri", "properties"}
        for key in ("shortDescription", "fullDescription", "help"):
            assert rule[key]["text"]
        assert len(rule["fullDescription"]["text"]) <= 1024
        assert "security" in rule["properties"]["tags"]
        assert len(set(rule["properties"]["tags"])) == len(rule["properties"]["tags"])  # the schema wants unique tags
        if "security-severity" in rule["properties"]:
            assert re.fullmatch(r"\d+\.\d", rule["properties"]["security-severity"])
    for result in run["results"]:
        assert result.keys() == {"ruleId", "ruleIndex", "level", "message", "locations", "partialFingerprints", "properties"}
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")
        assert result["message"]["text"]
        location, = result["locations"]
        uri = urlsplit(location["physicalLocation"]["artifactLocation"]["uri"])
        assert uri.path and not (uri.scheme or uri.netloc or uri.query or uri.fragment or uri.path.startswith("/"))
        assert location["physicalLocation"]["region"] == {"startLine": 1}
        assert location["logicalLocations"][0]["fullyQualifiedName"]
        assert re.fullmatch(r"[0-9a-f]{24}", result["partialFingerprints"]["primaryLocationLineHash"])
    invocation, = run["invocations"]
    assert isinstance(invocation["executionSuccessful"], bool)
    assert datetime.fromisoformat(invocation["startTimeUtc"]) <= datetime.fromisoformat(invocation["endTimeUtc"])
    for note in invocation["toolExecutionNotifications"]:
        assert note["level"] in ("error", "warning") and note["message"]["text"]
    return run


def notes(run):
    return [(note["level"], note["message"]["text"]) for note in run["invocations"][0]["toolExecutionNotifications"]]


def uris(run):
    return [result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for result in run["results"]]


@pytest.fixture
def report():
    """A finished report of one host with one service per given CVE, and the given web findings."""
    def make(*cves, host=HOST, web=()):
        job = CliScanJob(host, {})
        record = job.get_or_create_host(host)
        for port, cve in enumerate(cves, 1):
            record["ports"].append({"port": port, "service": "s", "product": "Product", "version": "1.0", "protocol": "tcp"})
            record["vulns"].append({"cve": "CVE-2025-0001", "description": "Text.", "severity": "high", "cvss": 7.5,
                                    "keyword": "Product 1.0", "port": port, "protocol": "tcp", "categories": [],
                                    "data_source": "online", "database_updated_at": None} | cve)
        for row in web:
            job.add_web_finding(host, row["url"], ScanContext(row["url"], MagicMock()).annotate(row))
        return job.finish()
    return make


def test_a_cli_scan_saves_its_cves(scan, local_database):
    argv = ("-ot", "sarif", "-t", HOST, "--offline", "--vuln-db", str(local_database))
    log = scan(*argv)
    run = check_structure(log)
    result = next(row for row in run["results"] if row["ruleId"] == "CVE-2025-1234")
    location, = result["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == f"{HOST}/tcp/22"
    assert location["logicalLocations"] == [{"fullyQualifiedName": f"{HOST}:22/tcp", "kind": "service"}]
    assert "OpenSSH" in result["message"]["text"] and f"{HOST}:22/tcp" in result["message"]["text"]
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["helpUri"] == "https://nvd.nist.gov/vuln/detail/CVE-2025-1234"
    assert run["invocations"][0]["executionSuccessful"] is True and notes(run) == []
    assert run["properties"]["target"] == HOST and run["properties"]["status"] == "completed"

    again = check_structure(scan(*argv))
    assert again["properties"]["scan_id"] != run["properties"]["scan_id"]
    assert [row["partialFingerprints"] for row in again["results"]] == [row["partialFingerprints"] for row in run["results"]]


def test_a_daemon_scan_saves_sarif_when_its_config_says_so(scan, local_database, tmp_path):
    config = tmp_path / "autopwn-daemon.conf"
    config.write_text(f"[AUTOPWN]\nscan_interval = 60\ntarget = {HOST}\noffline = true\nvuln_db = {local_database}\n"
                      "output_type = sarif\n", encoding="utf-8")
    assert check_structure(scan("-c", str(config)))["results"]
    autopwn.sleep.assert_called_once_with(60)


@pytest.mark.parametrize("userinfo", ["", "us3r-ZQ:pw-ZQ@"])
def test_the_target_is_redacted_everywhere(scan, monkeypatch, userinfo):
    """The real web check runs against a closed loopback port, so its coverage note names the target too."""
    from autopwn_suite.web.webvuln import webvuln
    monkeypatch.setattr(autopwn, "webvuln", webvuln)
    monkeypatch.setattr(autopwn, "UserConfirmation", lambda args: (False, False, False))
    log = scan("-ot", "sarif", "--api", "k3y-ZQ", "-t", f"http://{userinfo}127.0.0.1:9/app?nick=val-ZQ#frag-ZQ")
    run = check_structure(log)
    assert "ZQ" not in json.dumps(log)
    assert run["properties"]["target"] == "http://127.0.0.1:9/app?nick=REDACTED"
    if not userinfo:  # web checks refuse a target with credentials before the first request
        assert any("web checks partial" in text for _, text in notes(run))


def test_a_scan_that_fails_saves_a_valid_log_without_the_exception_text(scan, two_services):
    two_services(fail=RuntimeError("HTTP 429 for key-ZQ"))
    log = scan("-ot", "sarif", "--api", "key-ZQ", "-t", HOST, exits=True)
    run = check_structure(log)
    assert run["invocations"][0]["executionSuccessful"] is False
    assert ("error", "Scan aborted (RuntimeError)") in notes(run)
    assert [row["ruleId"] for row in run["results"]] == ["CVE-OpenSSH"]  # what was found before the failure
    assert "ZQ" not in json.dumps(log)


def test_a_scan_that_fails_before_any_host_saves_a_valid_log(scan, monkeypatch):
    monkeypatch.setattr(autopwn, "StartScanning", MagicMock(side_effect=RuntimeError("secret-ZQ")))
    run = check_structure(scan("-ot", "sarif", "--api", "unused", "-t", HOST, exits=True))
    assert run["results"] == run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is False
    assert notes(run) == [("error", "Scan aborted (RuntimeError)")]


def test_a_host_that_was_not_observed_is_noted(scan, local_database):
    autopwn.PortScan.return_value = MagicMock(all_hosts=lambda: [], __getitem__=MagicMock(side_effect=KeyError))
    run = check_structure(scan("-ot", "sarif", "-t", HOST, "--offline", "--vuln-db", str(local_database)))
    assert run["results"] == [] and run["invocations"][0]["executionSuccessful"] is True
    assert notes(run) == [("warning", f"{HOST}: scan not_observed, CVE lookup not_run")]


@pytest.mark.parametrize("severity, cvss, level, score", [
    ("critical", 9.8, "error", "9.8"), ("high", 7, "error", "7.0"), ("medium", 5.0, "warning", "5.0"),
    ("low", 2.1, "note", "2.1"), ("none", 0, "note", None), ("unknown", 0, "warning", None),
])
def test_severity_sets_the_level_and_a_known_score_the_security_severity(report, severity, cvss, level, score):
    run = check_structure(sarif_log(report({"severity": severity, "cvss": cvss})))
    assert run["results"][0]["level"] == level
    assert run["tool"]["driver"]["rules"][0]["properties"].get("security-severity") == score


def test_one_cve_on_two_services_is_one_rule_with_two_alerts(report):
    run = check_structure(sarif_log(report({}, {"cve": "CVE-2025-0002"}, {})))
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["CVE-2025-0001", "CVE-2025-0002"]
    assert [row["ruleIndex"] for row in run["results"]] == [0, 1, 0]
    assert len({row["partialFingerprints"]["primaryLocationLineHash"] for row in run["results"]}) == 3


def test_a_cve_of_a_port_that_is_not_listed_is_kept(report):
    run = check_structure(sarif_log(report({"port": 99})))
    assert uris(run) == [f"{HOST}/tcp/99"] and "Product 1.0" in run["results"][0]["message"]["text"]


def test_an_id_that_is_no_cve_gets_no_reference_and_an_empty_description_is_filled(report):
    run = check_structure(sarif_log(report({"cve": "../x", "description": ""})))
    rule, = run["tool"]["driver"]["rules"]
    assert "helpUri" not in rule and rule["fullDescription"]["text"] == "../x"


def test_a_long_description_is_cut_for_github_but_whole_in_the_help(report):
    rule, = check_structure(sarif_log(report({"description": "d" * 3000})))["tool"]["driver"]["rules"]
    assert len(rule["fullDescription"]["text"]) == 1024 and rule["help"]["text"] == "d" * 3000


def test_scanned_and_cve_text_cannot_add_a_link(report):
    link = "[fix](https://evil.test)"
    log = sarif_log(report({"description": link}, web=[finding("CORS", "http://a.test/", link)]))
    check_structure(log)
    assert "](" not in json.dumps(log)


def test_an_ipv6_host_is_a_relative_uri(report):
    run = check_structure(sarif_log(report({}, host="2001:db8::1")))
    assert uris(run) == ["2001%3Adb8%3A%3A1/tcp/1"]
    assert run["results"][0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "[2001:db8::1]:1/tcp"


def test_web_findings_are_results(report):
    url = "https://a.test/login?next=1"
    run = check_structure(sarif_log(report(web=[
        finding("SQLI", url, "error shown", parameter="next", severity="high"),
        finding("WEB_CONFIG", url, "Missing header A"), finding("WEB_CONFIG", url, "Missing header B")])))
    sqli, config = run["tool"]["driver"]["rules"]
    assert sqli["helpUri"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert "external/cwe/cwe-89" in sqli["properties"]["tags"]
    assert "security-severity" not in sqli["properties"]
    assert config["helpUri"].startswith("https://wstg.owasp.org/")
    first = run["results"][0]
    assert first["level"] == "error"
    assert first["message"]["text"] == f"SQL injection at {url}, parameter next: error shown"
    assert first["locations"][0]["logicalLocations"] == [{"fullyQualifiedName": url, "kind": "endpoint"}]
    assert uris(run) == ["a.test/tcp/443/login"] * 3
    assert len({row["partialFingerprints"]["primaryLocationLineHash"] for row in run["results"]}) == 3


@pytest.mark.parametrize("url, uri", [
    ("http://a.test", "a.test/tcp/80"),
    ("http://[::1]:8080/a%20b/c:d", "%3A%3A1/tcp/8080/a%20b/c%3Ad"),
    ("http://a.test/../%2e%2e/./x%2Fy//z/", "a.test/tcp/80/x%2Fy/z"),
    ("http://a.test:99999/x", HOST + "/tcp"),
    ("http://[bad/x", HOST + "/tcp"),
])
def test_a_url_a_host_chose_stays_a_relative_path_below_its_host(report, url, uri):
    result = report(web=[finding("DIR", "http://placeholder.test/", "e", severity="info")])
    result["web_findings"][0]["url"] = url
    run = check_structure(sarif_log(result))
    assert uris(run) == [uri] and run["results"][0]["level"] == "note"


def fingerprints(log):
    return [row["partialFingerprints"]["primaryLocationLineHash"] for row in check_structure(log)["results"]]


@pytest.mark.parametrize("kind", ["XSS", "OPEN_REDIRECT", "SQLI_BOOLEAN", "ERROR_DISCLOSURE"])
def test_a_probe_with_a_random_value_keeps_its_fingerprint_in_the_next_scan(report, web_response, kind):
    """The real probes run twice against the same vulnerable page; only their random values differ."""
    def respond(url, **kwargs):
        value = parse_qs(urlsplit(url).query).get("next", [""])[0]
        if kind == "XSS":
            return web_response(f"<p>{value}</p>", url=url, headers={"Content-Type": "text/html"})
        if kind == "OPEN_REDIRECT":
            return web_response(url=url, status=302, headers={"Location": value})
        if kind == "ERROR_DISCLOSURE":
            return web_response('Traceback (most recent call last):\n  File "app.py"', url=url, status=500)
        condition = re.search(r"(\d+)=(\d+)", value)
        return web_response("no rows" if condition and condition[1] != condition[2] else "Account list: " + "alice, bob, carol; " * 20, url=url)

    def probe():
        url, log, console = "http://a.test/go?next=1&page=2", MagicMock(), MagicMock()
        client = ProbeClient(url, log)
        with (patch("autopwn_suite.web.xss.scoped_get", side_effect=lambda get, url, **kwargs: respond(url)),
              patch("autopwn_suite.web.dirbust.get", side_effect=respond),
              patch("autopwn_suite.web.http.request", side_effect=lambda method, url, **kwargs: respond(url))):
            found = {"XSS": lambda: XSSScanner(log, console).test_xss(url),
                     "OPEN_REDIRECT": lambda: check_redirects(client, url, console),
                     "SQLI_BOOLEAN": lambda: BooleanSQLIScanner(client, console).test(url),
                     "ERROR_DISCLOSURE": lambda: dirbust("http://a.test/", console, log)}[kind]()
        return [row for row in found if row["type"] == kind][:1]

    first, second = report(web=probe()), report(web=probe())
    assert first["web_findings"][0]["url"] != second["web_findings"][0]["url"]
    assert first["web_findings"][0]["id"] != second["web_findings"][0]["id"]  # the dashboard's ID is unchanged
    assert fingerprints(sarif_log(first)) == fingerprints(sarif_log(second)) != []


def test_only_the_value_of_the_tested_parameter_is_left_out_of_the_fingerprint(report):
    def key(url="http://a.test/go?next=1&page=2", evidence="e", parameter="next", kind="XSS"):
        return fingerprints(sarif_log(report(web=[finding(kind, url, evidence, parameter=parameter)])))[0]
    assert key() == key("http://a.test/go?next=other&page=2")
    others = [key("http://a.test/go?next=1&page=3"), key("http://a.test/x?next=1&page=2"), key("http://b.test/go?next=1&page=2"),
              key(evidence="f"), key(parameter="page"), key(parameter=None), key(kind="SQLI")]
    assert len({key(), *others}) == len(others) + 1
    # A name with a character that `printable` removes is encoded in the URL and shorter in `parameter`.
    assert key("http://a.test/go?ne\u200bxt=1", parameter="ne\u200bxt") == key("http://a.test/go?ne\u200bxt=2", parameter="ne\u200bxt")
