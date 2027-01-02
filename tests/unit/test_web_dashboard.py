# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
import builtins
import email
import email.policy
import html
import importlib
import json
import re
import sys
import threading
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest

from autopwn_suite.nmap_progress import ScanCancelled
from autopwn_suite.web.options import normalize_options
from autopwn_suite.web.runtime import ScanContext, WebBudgetExceeded
from tests.auth_helpers import authenticated_app


@pytest.fixture
def dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    sys.modules.pop("autopwn_suite.web_ui", None)
    wu = importlib.import_module("autopwn_suite.web_ui")
    wu._settings = {}
    wu._scans.clear()
    app = authenticated_app(wu)
    app.config["TESTING"] = True
    return wu, app.test_client()


@pytest.mark.unit
@pytest.mark.parametrize("bad", [{"request_budget": True}, {"timeout": 0}, {"max_depth": 20}, {"checks": {"sqli": "yes"}}, {"unknown": 1}, {"checks": {"unknown": True}}])
def test_web_controls_are_strictly_validated(dashboard, bad):
    wu, client = dashboard
    with patch.object(wu, "_launch_scan") as launch:
        assert client.post("/api/scan/start", json={"target": "192.0.2.1", "scan_web": True, "web_options": bad}).status_code == 400
    launch.assert_not_called()


@pytest.mark.unit
def test_profile_controls_merge_and_survive_schedule_validation(dashboard):
    wu, client = dashboard
    profile = client.post("/api/profiles", json={"name": "Web", "scan_ports": False, "scan_web": True,
        "web_options": {"request_budget": 90, "checks": {"sqli": False}}}).get_json()
    assert profile["config"]["scan_vulns"] is False
    updated = client.put("/api/profiles/" + profile["id"], json={"web_options": {"checks": {"cors": False}}}).get_json()
    assert updated["config"]["web_options"]["request_budget"] == 90
    assert not updated["config"]["web_options"]["checks"]["sqli"]
    assert not updated["config"]["web_options"]["checks"]["cors"]
    schedule = client.post("/api/schedules", json={"name": "Site", "target": "https://example.com/app?q=1", "profile_id": profile["id"]})
    assert schedule.status_code == 201


@pytest.mark.unit
def test_web_only_accepts_url_and_network_scans_reject_url(dashboard):
    wu, client = dashboard
    with patch.object(wu, "_launch_scan", return_value=MagicMock(id="job")) as launch:
        assert client.post("/api/scan/start", json={"target": "https://example.com:8443/app?q=1", "scan_web": True, "scan_ports": False}).status_code == 200
        assert launch.call_args.args[0]["skip_discovery"] is True
        assert client.post("/api/scan/start", json={"target": "https://example.com/app"}).status_code == 400
        assert client.post("/api/scan/start", json={"target": "https://user:secret@example.com/", "scan_web": True, "scan_ports": False}).status_code == 400


@pytest.mark.unit
def test_offline_policy_rejects_web_launch_and_skips_scheduled_web(dashboard):
    wu, client = dashboard
    wu._settings["offline_mode"] = True
    with patch.object(wu, "_launch_scan") as launch:
        assert client.post("/api/scan/start", json={"target": "example.com", "scan_web": True, "scan_ports": False}).status_code == 409
    launch.assert_not_called()
    job = wu.ScanJob("job", "example.com", {"scan_web": True, "vulnerability_source": "offline"})
    with patch("autopwn_suite.web.webvuln.webvuln") as web:
        assert wu._run_host_web(job, "example.com", ["example.com"], MagicMock(), MagicMock()) is False
    web.assert_not_called()
    assert job.hosts_list()[0]["web_status"] == "skipped_offline"


@pytest.mark.unit
def test_web_only_runs_without_nmap_and_exports_findings(dashboard):
    wu, client = dashboard
    config = wu._profile_config({"scan_web": True, "scan_ports": False}) | {"target": "https://example.com/"}
    job = wu.ScanJob("job", config["target"], config)
    result = {"id": "finding", "type": "CORS", "url": "https://example.com/", "details": {"title": "CORS"}, "evidence": "repeatable", "severity": "medium"}
    def scan(endpoint, log, console, **kwargs):
        kwargs["on_finding"](result)
        kwargs["on_complete"]({"status": "completed", "requests": 3, "target": endpoint, "issues": []})
        return [result]
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu.shutil, "which", return_value=None), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    assert job.status == "completed"
    assert "[+] Scan job completed." in [entry["msg"] for entry in wu._log_history]
    assert client.get("/api/web/findings").get_json()[0]["id"] == "finding"
    assert client.get("/api/web/findings/job/finding").get_json()["host"] == "example.com"
    assert job.to_full_dict()["web_findings"][0]["id"] == "finding"


@pytest.mark.unit
def test_context_enforces_global_budget_and_cancellation():
    context = ScanContext("https://example.com/", MagicMock(), controls={"request_budget": 20})
    for _ in range(20):
        context.before()
    with pytest.raises(WebBudgetExceeded):
        context.before()
    assert context.requests == 20
    stopped = ScanContext("https://example.com/", MagicMock(), should_stop=lambda: True)
    with pytest.raises(ScanCancelled):
        stopped.before()


@pytest.mark.unit
def test_successful_web_checks_do_not_erase_failed_cve_coverage(dashboard):
    wu, _ = dashboard
    nm = MagicMock()
    nm.all_hosts.return_value = ["192.0.2.1"]
    nm.__getitem__.return_value = {"addresses": {}, "tcp": {80: {"state": "open", "name": "http", "product": "nginx", "version": "1.0"}}}
    config = wu._profile_config({"scan_web": True, "skip_discovery": True}) | {"target": "192.0.2.1"}
    job = wu.ScanJob("job", config["target"], config)
    def scan(endpoint, log, console, **kwargs):
        kwargs["on_complete"]({"status": "completed", "requests": 1, "target": endpoint, "issues": []})
        return []
    with patch.object(wu.shutil, "which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", return_value=nm), \
         patch("autopwn_suite.nist_search.searchCVE", side_effect=RuntimeError("NVD unavailable")), \
         patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu, "_notify"):
        wu._run_scan(job)
    host = job.hosts_list()[0]
    assert job.status == "partial"
    assert host["web_status"] == "completed"
    assert host["lookup_status"] == "partial"
    assert host["scan_status"] == "partial"


@pytest.mark.unit
def test_ports_say_whether_their_service_could_be_searched_for(dashboard):
    """The page writes "no CVEs" only for a service that was searched for; the reports keep their fields."""
    wu, client = dashboard
    nm = MagicMock()
    nm.all_hosts.return_value = ["192.0.2.1"]
    nm.__getitem__.return_value = {"addresses": {}, "tcp": {
        80: {"state": "open", "name": "http", "product": "nginx", "version": "1.0"},
        3306: {"state": "open", "name": "mysql", "product": "", "version": ""}}}
    config = wu._profile_config({"skip_discovery": True}) | {"target": "192.0.2.1"}
    job = wu.ScanJob("job", config["target"], config)
    with patch.object(wu.shutil, "which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", return_value=nm), \
         patch("autopwn_suite.nist_search.searchCVE", return_value=[]), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    ports = client.get("/api/scans/job/hosts").get_json()[0]["ports"]
    assert {port["port"]: port["searched"] for port in ports} == {80: True, 3306: False}
    assert all("searched" not in port for port in job.to_full_dict()["hosts"][0]["ports"])


@pytest.mark.unit
def test_markup_in_a_service_banner_does_not_fail_the_scan_job(dashboard):
    wu, _ = dashboard
    nm = MagicMock()
    nm.all_hosts.return_value = ["192.0.2.1"]
    nm.__getitem__.return_value = {"addresses": {}, "tcp": {21: {"state": "open", "name": "ftp", "product": "[/bold]", "version": "[/admin] 1.0"}}}
    config = wu._profile_config({"skip_discovery": True, "scan_vulns": False}) | {"target": "192.0.2.1"}
    job = wu.ScanJob("job", config["target"], config)
    with patch.object(wu.shutil, "which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", return_value=nm), patch.object(wu, "_notify"):
        wu._run_scan(job)
    assert job.status == "completed"
    assert [(port["product"], port["version"]) for port in job.hosts_list()[0]["ports"]] == [("[/bold]", "[/admin] 1.0")]


@pytest.mark.unit
def test_selected_header_only_check_makes_one_request_and_records_redacted_evidence(web_response):
    from autopwn_suite.web.webvuln import webvuln
    controls = normalize_options()
    controls["checks"] = {name: name == "headers" for name in controls["checks"]}
    found, summary = [], {}
    url = "http://example.com/?token=private-token"
    with patch("autopwn_suite.web.webvuln.get", return_value=web_response("<html>Home</html>", url=url)) as get, patch("autopwn_suite.web.webvuln.crawl") as crawl, patch("autopwn_suite.web.webvuln.dirbust") as dirs:
        results = webvuln(url, MagicMock(), MagicMock(), controls=controls, on_finding=found.append, on_complete=summary.update)
    get.assert_called_once()
    crawl.assert_not_called()
    dirs.assert_not_called()
    assert results and found
    assert "private-token" not in str(results)
    assert all(item["reproduction"]["requests"][0]["redacted"] for item in results)
    assert summary["requests"] == 1


@pytest.mark.unit
def test_scan_evidence_removes_url_credentials_from_redirect_headers(web_response):
    context = ScanContext("http://example.com/", MagicMock())
    response = web_response(headers={"Location": "https://user:password@example.com/?token=secret#private"})
    response.autopwn_truncated = False
    record = context.capture(response, "GET", "http://example.com/", {}, context.before())
    assert record["response"]["headers"]["Location"] == "https://example.com/?token=REDACTED"


TYPED_TARGET = "https://example.com:8443/app?nick=hunter2&q=1#access_token=abc"
SHOWN_TARGET = "https://example.com:8443/app?nick=REDACTED&q=REDACTED"


def web_only_job(wu, target=TYPED_TARGET):
    config = wu._profile_config({"scan_web": True, "scan_ports": False}) | {"target": target}
    return wu.ScanJob("job", target, config)


@pytest.mark.unit
def test_scan_record_exports_show_a_redacted_target_and_the_scan_keeps_the_one_typed(dashboard):
    wu, client = dashboard
    job, scanned = web_only_job(wu), []
    def scan(endpoint, log, console, **kwargs):
        scanned.append(endpoint)
        kwargs["on_complete"]({"status": "partial", "requests": 1, "target": endpoint, "issues": []})
        return []
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    assert scanned == [TYPED_TARGET] and job.status == "partial"
    # Status JSON (the list the history is drawn from, and one scan) and the downloaded JSON report; the printable report is drawn from the first.
    listed, single, download = (client.get("/api/scans").get_json()[0], client.get("/api/scans/job").get_json(),
                                json.loads(client.get("/api/scans/job/download").data))
    for record in (listed, single, download):
        assert record["target"] == record["config"]["target"] == SHOWN_TARGET
        assert [row["endpoint"] for row in record["web_coverage"]] == [SHOWN_TARGET]
        assert record["web_coverage"][0]["target"] == SHOWN_TARGET
    assert "hunter2" not in client.get("/api/scans").get_data(as_text=True) + client.get("/api/scans/job/download").get_data(as_text=True)
    # The record the scan runs from is untouched, and so is what a second run reaches after Resume.
    assert job.target == job.config["target"] == TYPED_TARGET
    with patch.object(wu.threading, "Thread") as thread:
        assert client.post("/api/scans/job/resume", json={}).status_code == 200
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu, "_notify"):
        thread.call_args.kwargs["target"](*thread.call_args.kwargs["args"])
    assert scanned == [TYPED_TARGET, TYPED_TARGET]
    assert job.target == job.config["target"] == TYPED_TARGET


@pytest.mark.unit
def test_network_scan_targets_are_shown_as_typed(dashboard):
    wu, client = dashboard
    job = wu.ScanJob("job", "192.0.2.0/24", wu._profile_config({}) | {"target": "192.0.2.0/24"})
    wu._register_scan(job)
    record = client.get("/api/scans/job").get_json()
    assert record["target"] == record["config"]["target"] == "192.0.2.0/24"


@pytest.mark.unit
def test_starting_a_web_scan_answers_with_a_redacted_target_and_launches_the_one_typed(dashboard):
    wu, client = dashboard
    with patch.object(wu, "_launch_scan", return_value=MagicMock(id="job")) as launch:
        response = client.post("/api/scan/start", json={"target": TYPED_TARGET, "scan_web": True, "scan_ports": False})
    assert response.status_code == 200 and launch.call_args.args[0]["target"] == TYPED_TARGET
    assert response.get_json()["message"] == "Scan started for " + SHOWN_TARGET


@pytest.mark.unit
def test_finding_and_coverage_endpoints_hide_every_value_of_the_target(dashboard):
    wu, client = dashboard
    job = web_only_job(wu)
    result = {"id": "finding", "type": "CORS", "url": "https://example.com:8443/app", "details": {"title": "CORS"}, "evidence": "repeatable", "severity": "medium"}
    def scan(endpoint, log, console, **kwargs):
        kwargs["on_finding"](result)
        kwargs["on_complete"]({"status": "completed", "requests": 3, "target": endpoint, "issues": []})
        return [result]
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    assert client.get("/api/web/findings").get_json()[0]["endpoint"] == SHOWN_TARGET
    assert client.get("/api/web/findings/job/finding").get_json()["endpoint"] == SHOWN_TARGET
    # A completed endpoint is recognized again by the same redacted form, so a resumed scan does not repeat it.
    with patch("autopwn_suite.web.webvuln.webvuln") as again:
        wu._run_host_web(job, "example.com", [TYPED_TARGET], MagicMock(), MagicMock())
    again.assert_not_called()


def deliver_notifications(wu, job, monkeypatch):
    """Send the webhook and the e-mail of a finished scan to stand-ins and return what they received."""
    job.mark_done("completed")
    wu._settings["webhook"] = {"enabled": True, "url": "https://hooks.example.invalid/notify", "on_complete": True}
    wu._settings["email"] = {"enabled": True, "smtp_host": "smtp.example.invalid", "to_addr": "ops@example.invalid",
                             "from_addr": "autopwn@example.invalid", "on_complete": True}
    posted, mails = [], []
    monkeypatch.setattr(wu._requests, "post", lambda url, **kwargs: posted.append(json.loads(kwargs["data"])) or MagicMock(status_code=200))
    @contextmanager
    def smtp(cfg):
        server = MagicMock()
        server.sendmail.side_effect = lambda *args: mails.append(args[2])
        yield server
    monkeypatch.setattr(wu, "_smtp_connection", smtp)
    wu._deliver_webhook(job)
    wu._deliver_email(job)
    message = email.message_from_string(mails[0], policy=email.policy.default)
    return posted, message["Subject"], message.get_body(("html",)).get_content()


@pytest.mark.unit
def test_notifications_carry_the_redacted_target(dashboard, monkeypatch):
    wu, _ = dashboard
    posted, subject, body = deliver_notifications(wu, web_only_job(wu), monkeypatch)
    assert posted[0]["target"] == SHOWN_TARGET
    assert SHOWN_TARGET in subject and html.escape(SHOWN_TARGET) in body
    assert "hunter2" not in str(posted) + subject + body


def port_scan_job(wu, monkeypatch, *, root, **controls):
    """Run a dashboard port scan of 192.0.2.1 through the real PortScan, with an Nmap stand-in that records
    the command line scan_with_progress would run in its XML like Nmap does, and return the job."""
    ran = []
    def nmap(scanner, hosts, arguments, progress=None, should_stop=None):
        assert progress is not None
        ran.append(" ".join(["/usr/bin/nmap", "-oX", "-", "-v", "--stats-every", "1s", hosts, *arguments.split()]))
        scanner.load_xml(f'<nmaprun args="{html.escape(ran[-1])}"><host><status state="up"/>'
                         '<address addr="192.0.2.1" addrtype="ipv4"/></host><runstats><finished exit="success"/>'
                         '<hosts up="1" down="0" total="1"/></runstats></nmaprun>')
    scanner = importlib.import_module("autopwn_suite.scanner")
    monkeypatch.setattr(scanner, "is_root", lambda: root)
    monkeypatch.setattr(scanner, "scan_with_progress", nmap)
    config = wu._profile_config({"skip_discovery": True, "scan_vulns": False, **controls}) | {"target": "192.0.2.1"}
    config["nmap_flags"] = wu._build_nmap_flags(config)
    job = wu.ScanJob("job", config["target"], config)
    with patch.object(wu.shutil, "which", return_value="nmap"), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    assert job.status == "completed" and len(ran) == 1
    return job


def email_commands(body):
    return re.findall(r"<strong>Command:</strong> ([^<]*)</p>", body)


@pytest.mark.unit
@pytest.mark.parametrize("root, technique, command", [
    # The dashboard always sends a scan technique; without root the scanner drops it and -O.
    (False, "-sS", "nmap 192.0.2.1 -sV --host-timeout 240s -Pn -T 3"),
    # As root the chosen technique replaces -sS instead of being added after it, and -O runs once.
    (True, "-sT", "nmap 192.0.2.1 -sV --host-timeout 240s -Pn -O -T 3 -sT"),
])
def test_email_shows_the_nmap_command_that_ran(dashboard, monkeypatch, root, technique, command):
    # Without the executable path and the options the scanner adds for its own output and progress.
    wu, _ = dashboard
    job = port_scan_job(wu, monkeypatch, root=root, scan_technique=technique, os_detection=True)
    _, _, body = deliver_notifications(wu, job, monkeypatch)
    assert email_commands(body) == [command]


@pytest.mark.unit
def test_email_of_a_web_only_scan_shows_no_nmap_command(dashboard, monkeypatch):
    wu, _ = dashboard
    _, _, body = deliver_notifications(wu, web_only_job(wu), monkeypatch)
    assert email_commands(body) == [] and "nmap" not in body


@pytest.mark.unit
@pytest.mark.parametrize("os_detection, command", [
    # #157: the dashboard's OS Detection checkbox had no effect. As root the scanner always added -O, so an unticked
    # box still sent OS fingerprinting probes; ticking it only gave Nmap a second one.
    (True, "nmap 192.0.2.1 -sV --host-timeout 240s -Pn -O -T 3 -sT"),
    (False, "nmap 192.0.2.1 -sV --host-timeout 240s -Pn -T 3 -sT"),
])
def test_os_detection_checkbox_decides_whether_the_scan_sends_os_probes(dashboard, monkeypatch, os_detection, command):
    wu, _ = dashboard
    job = port_scan_job(wu, monkeypatch, root=True, scan_technique="-sT", os_detection=os_detection)
    _, _, body = deliver_notifications(wu, job, monkeypatch)
    assert email_commands(body) == [command]


BREAKERS = ["'", '"', "<", ">", "\u00a0", "\u2028", "\u3000"]


@pytest.mark.unit
@pytest.mark.parametrize("breaker", BREAKERS)
def test_a_breaker_character_in_the_typed_target_leaves_no_later_value_in_a_record_an_answer_or_a_notification(dashboard, monkeypatch, breaker):
    # The dashboard checks a web-only target against ASCII whitespace only, so these characters reach the job record.
    wu, client = dashboard
    typed = f"https://example.com:8443/app?nick=ZQ1{breaker}ZQ2&q=ZQ3#access_token=ZQ4"
    job = web_only_job(wu, typed)
    result = {"id": "finding", "type": "CORS", "url": "https://example.com:8443/app", "details": {"title": "CORS"}, "evidence": "repeatable", "severity": "medium"}
    def scan(endpoint, log, console, **kwargs):
        kwargs["on_finding"](result)
        kwargs["on_complete"]({"status": "completed", "requests": 3, "target": endpoint, "issues": []})
        return [result]
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=scan), patch.object(wu, "_notify"):
        wu._register_scan(job)
        wu._run_scan(job)
    assert job.status == "completed" and job.target == job.config["target"] == typed
    # Job record: status JSON, the list the history is drawn from, the downloaded JSON report; and the finding rows.
    records = [client.get("/api/scans/job").get_json(), client.get("/api/scans").get_json()[0], json.loads(client.get("/api/scans/job/download").data)]
    for record in records:
        assert record["target"] == record["config"]["target"] == SHOWN_TARGET
        assert [(row["endpoint"], row["target"]) for row in record["web_coverage"]] == [(SHOWN_TARGET, SHOWN_TARGET)]
    findings = client.get("/api/web/findings")
    assert findings.get_json()[0]["endpoint"] == SHOWN_TARGET
    # The answer to starting a scan with this target, and the webhook, the e-mail subject and its report.
    with patch.object(wu, "_launch_scan", return_value=MagicMock(id="job2")) as launch:
        response = client.post("/api/scan/start", json={"target": typed, "scan_web": True, "scan_ports": False})
    assert response.status_code == 200 and launch.call_args.args[0]["target"] == typed
    assert response.get_json()["message"] == "Scan started for " + SHOWN_TARGET
    posted, subject, body = deliver_notifications(wu, job, monkeypatch)
    assert posted[0]["target"] == SHOWN_TARGET and SHOWN_TARGET in subject and html.escape(SHOWN_TARGET) in body
    assert "ZQ" not in json.dumps(records) + findings.get_data(as_text=True) + response.get_data(as_text=True) + str(posted) + subject + body


@pytest.mark.unit
@pytest.mark.parametrize("typed,shown", [
    (TYPED_TARGET, SHOWN_TARGET),
    ("https://example.com/app?nick=ZQ1'ZQ2&token=ZQ3", "https://example.com/app?nick=REDACTED&token=REDACTED"),
    ("https://example.com/app?nick=ZQ1\u3000ZQ2&token=ZQ3", "https://example.com/app?nick=REDACTED&token=REDACTED"),
])
def test_the_scheduler_log_line_hides_the_target_it_fired_and_launches_the_one_stored(dashboard, typed, shown):
    wu, _ = dashboard
    schedule = {"id": "sched-0001", "name": "Site", "target": typed, "profile_id": "profile", "enabled": True}
    wu._schedules.clear()
    wu._schedules[schedule["id"]] = dict(schedule)
    wu._profiles["profile"] = {"config": {"scan_web": True, "scan_ports": False}}
    class Stop(Exception):
        pass
    events = []
    with patch.object(wu.time, "sleep", side_effect=[None, Stop]), patch.object(wu, "_should_fire", return_value=True), \
         patch.object(wu, "_previous_run_active", return_value=False), patch.object(wu, "_schedule_data", return_value=schedule), \
         patch.object(wu, "_launch_scan", return_value=MagicMock(id="job")) as launch, patch.object(wu, "_save_schedules"), \
         patch.object(wu, "_broadcast", side_effect=events.append), pytest.raises(Stop):
        wu._scheduler_loop()
    assert launch.call_args.args[0]["target"] == typed
    assert [event["msg"] for event in events] == ["[*] Scheduled scan fired: Site → " + shown]


@pytest.mark.unit
def test_a_failed_web_check_or_scan_logs_and_records_the_class_of_the_exception_only(dashboard, caplog):
    # A request error quotes the URL it sent, query included, and so can the text of any other exception.
    wu, client = dashboard
    quoted = "HTTPConnectionPool(host='example.com'): Max retries exceeded with url: /app?token=ZQ1 (Caused by NewConnectionError)"
    with patch("autopwn_suite.web.webvuln.webvuln", side_effect=RuntimeError(quoted)), caplog.at_level("DEBUG"):
        failed = wu._run_host_web(web_only_job(wu), "example.com", [TYPED_TARGET], MagicMock(), MagicMock())
    assert failed and "Web application check failed (RuntimeError)" in caplog.text
    assert "ZQ1" not in caplog.text and "Traceback" not in caplog.text
    for index, (error, label) in enumerate([(RuntimeError(quoted), "Unexpected error (RuntimeError)"), (SystemExit(quoted), "Scan aborted (SystemExit)")]):
        job, events = web_only_job(wu), []
        job.id = f"failing{index}"
        wu._register_scan(job)
        with patch.object(wu, "_run_host_web", side_effect=error), patch.object(wu, "_notify"), patch.object(wu, "_broadcast", side_effect=events.append):
            wu._run_scan(job)
        record = client.get(f"/api/scans/failing{index}").get_json()
        assert record["status"] == "error" and record["error"] == label
        assert [event["msg"] for event in events if event.get("level") == "error"] == [f"[-] {label}."]
        assert "ZQ1" not in json.dumps(record) + str(events)


# The text of an exception can quote Nmap's stderr, a file path, a host name or a URL (AUTOPWN-SA-2026-024).
EXCEPTION_TEXT = "secret-marker /etc/x"


def logged_lines(client, caplog):
    """The log lines that reach the browser (`/api/log`, also the SSE history), after checking that neither they nor
    the server log carry the exception's text or a traceback."""
    lines = [event["msg"] for event in client.get("/api/log").get_json()]
    for text in (json.dumps(lines), caplog.text):
        assert "secret-marker" not in text and "/etc/x" not in text and "Traceback" not in text
    return lines


@pytest.mark.unit
def test_a_failed_host_discovery_logs_the_class_of_the_exception_only(dashboard, caplog):
    wu, client = dashboard
    job = wu.ScanJob("discovery", "192.0.2.0/30", {"target": "192.0.2.0/30", "scan_ports": False, "scan_vulns": False})
    with patch("shutil.which", return_value="nmap"), patch("autopwn_suite.scanner.DiscoverHosts", side_effect=RuntimeError(EXCEPTION_TEXT)), \
         patch.object(wu, "_notify"), caplog.at_level("DEBUG"):
        wu._run_scan(job)
    assert "[-] Host discovery failed (RuntimeError)." in logged_lines(client, caplog)


@pytest.mark.unit
@pytest.mark.parametrize("error", [RuntimeError(EXCEPTION_TEXT), SystemExit(EXCEPTION_TEXT)])
def test_a_failed_port_scan_logs_the_class_of_the_exception_only(dashboard, caplog, error):
    wu, client = dashboard
    job = wu.ScanJob("ports", "192.0.2.1", {"target": "192.0.2.1", "skip_discovery": True, "scan_vulns": False})
    with patch("shutil.which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", side_effect=error), \
         patch.object(wu, "_notify"), caplog.at_level("DEBUG"):
        wu._run_scan(job)
    assert job.status == "partial"
    assert f"[-] Port scan failed for 192.0.2.1 ({type(error).__name__})." in logged_lines(client, caplog)


@pytest.mark.unit
@pytest.mark.parametrize("source,shown", [
    ("online", "lookup failed (RuntimeError)."),
    # Without a local database to fall back on, the error is the database's own fixed text, which says what to do.
    ("auto", "NVD lookup failed and no local vulnerability database is available."),
])
def test_a_failed_vulnerability_lookup_logs_the_class_of_the_exception_only(dashboard, caplog, source, shown):
    wu, client = dashboard
    nm = MagicMock()
    nm.all_hosts.return_value = ["192.0.2.1"]
    nm.__getitem__.return_value = {"addresses": {}, "tcp": {80: {"state": "open", "name": "http", "product": "nginx", "version": "1.0"}}}
    job = wu.ScanJob("lookup", "192.0.2.1", {"target": "192.0.2.1", "skip_discovery": True, "vulnerability_source": source})
    with patch("shutil.which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", return_value=nm), \
         patch("autopwn_suite.nist_search.searchCVE", side_effect=RuntimeError(EXCEPTION_TEXT)), \
         patch.object(wu, "_notify"), caplog.at_level("DEBUG"):
        wu._run_scan(job)
    assert job.status == "partial"
    failures = [line for line in logged_lines(client, caplog) if line.startswith("[-] CVE search error")]
    assert failures and all(shown in line for line in failures)


@pytest.mark.unit
@pytest.mark.parametrize("failing,shown,logged", [
    ("_launch_scan", "[!] Scheduled scan skipped (Site): unexpected error (RuntimeError).", "Scheduled scan failed (RuntimeError)"),
    # The scan is already running when saving its last run fails, so it was not skipped.
    ("_save_schedules", "[!] Scheduled scan started (Site), but saving the schedule failed (RuntimeError).",
     "Scheduled scan started, but saving the schedule failed (RuntimeError)"),
])
def test_a_failed_scheduled_scan_logs_the_class_of_the_exception_only(dashboard, caplog, failing, shown, logged):
    wu, client = dashboard
    schedule = {"id": "sched-0001", "name": "Site", "target": "192.0.2.10", "profile_id": "profile", "enabled": True}
    wu._schedules.clear()
    wu._schedules[schedule["id"]] = dict(schedule)
    wu._profiles["profile"] = {"config": {}}
    class Stop(Exception):
        pass
    failure = {failing: {"side_effect": RuntimeError(EXCEPTION_TEXT)}}
    with patch.object(wu.time, "sleep", side_effect=[None, Stop]), patch.object(wu, "_should_fire", return_value=True), \
         patch.object(wu, "_previous_run_active", return_value=False), patch.object(wu, "_schedule_data", return_value=schedule), \
         patch.object(wu, "_launch_scan", **failure.get("_launch_scan", {"return_value": MagicMock(id="job")})) as launch, \
         patch.object(wu, "_save_schedules", **failure.get("_save_schedules", {})), caplog.at_level("DEBUG"), pytest.raises(Stop):
        wu._scheduler_loop()
    launch.assert_called_once()
    assert shown in logged_lines(client, caplog)
    assert logged in caplog.text


@pytest.mark.unit
def test_a_failed_update_hold_check_logs_the_class_of_the_exception_only(dashboard, caplog):
    wu, client = dashboard
    class Stop(Exception):
        pass
    with patch.object(wu.time, "sleep", side_effect=[None, Stop]), \
         patch.object(wu, "_scheduler_update_hold", side_effect=RuntimeError(EXCEPTION_TEXT)), \
         caplog.at_level("DEBUG"), pytest.raises(Stop):
        wu._scheduler_loop()
    logged_lines(client, caplog)
    assert "Could not check whether an update holds scheduled scans (RuntimeError)" in caplog.text


@pytest.fixture
def turkish_server(dashboard, monkeypatch):
    """A dashboard whose server was started in Turkish; requests choose their own language with X-App-Language."""
    monkeypatch.setattr(builtins, "_", builtins._)
    monkeypatch.setattr(builtins, "ngettext", builtins.ngettext)
    wu, client = dashboard
    wu.i18n.install("tr")
    yield wu, client
    wu.i18n.use(None)  # the test client answers in this thread


@pytest.mark.unit
def test_scan_output_is_in_the_language_of_the_dashboard_that_started_or_resumed_the_scan(turkish_server):
    wu, client = turkish_server
    texts, threads, start = [], [], threading.Thread.start
    with patch.object(wu, "_run_host_web", side_effect=lambda *_a: texts.append(builtins._("Scan Report"))), \
         patch.object(wu, "_notify"), \
         patch.object(threading.Thread, "start", autospec=True, side_effect=lambda t: (threads.append(t), start(t))):
        def post(path, language, body):
            headers = {"X-App-Language": language} if language else {}
            response = client.post(path, json=body, headers=headers)
            assert response.status_code == 200, response.get_json()
            threads[-1].join(30)
            return response.get_json()["scan_id"]

        target = {"target": "https://example.com/", "scan_web": True, "scan_ports": False}
        for language, text in ((None, "Tarama Raporu"), ("xx", "Tarama Raporu"), ("tr", "Tarama Raporu"), ("en", "Scan Report")):
            scan_id = post("/api/scan/start", language, target)
            assert texts.pop() == text and not texts
        job = wu._scans[scan_id]
        assert wu._notification_gettext(job.language)("Scan Report") == "Scan Report"
        job.status = "stopped"
        job._completed_hosts.clear()
        post(f"/api/scans/{scan_id}/resume", "tr", {})
        assert texts == ["Tarama Raporu"]


def stream_lines(client, query, count):
    stream = client.get("/api/events?" + query, buffered=False)
    try:
        frames = [next(stream.response).decode() for _ in range(count)]
    finally:
        stream.close()
    return [json.loads(frame.split("data: ", 1)[1])["msg"] for frame in frames]


@pytest.mark.unit
def test_the_output_is_in_the_language_of_the_page_that_reads_it(turkish_server):
    """Changing the language reloads the page: the lines it already showed come back in the new one."""
    wu, client = turkish_server
    wu._log_history.clear()
    nm = MagicMock()
    nm.all_hosts.return_value = ["192.0.2.1"]
    nm.__getitem__.return_value = {"addresses": {}, "tcp": {80: {"state": "open", "name": "http", "product": "nginx", "version": "1.0"}}}
    job = wu.ScanJob("abcdef0123", "192.0.2.0/30", {"target": "192.0.2.0/30", "vulnerability_source": "online"})
    job.language = "en"
    def port_scan(target, log, *_args, **_options):
        log.logger("info", builtins._("Scanning {target} for open ports ...").format(target=target))
        return nm

    with patch("shutil.which", return_value="nmap"), patch("autopwn_suite.scanner.PortScan", side_effect=port_scan), \
         patch("autopwn_suite.scanner.DiscoverHosts", return_value=["192.0.2.1"]), \
         patch("autopwn_suite.nist_search.searchCVE", side_effect=RuntimeError("no")), patch.object(wu, "_notify"):
        wu._run_scan(job)
        wu.i18n.use(None)
    wu._skip_scheduled_run({"id": "s", "name": "Site"}, wu.N_("web checks are disabled in offline mode."))

    def lines(language):
        headers = {"X-App-Language": language} if language else {}
        return [entry["msg"] for entry in client.get("/api/log", headers=headers).get_json() if entry["msg"]]

    english, turkish = lines("en"), lines("tr")
    assert "[*] Starting scan on 192.0.2.0/30" in english and "[+] 1 host(s) discovered" in english
    assert "[*] 192.0.2.0/30 taraması başlatılıyor" in turkish and "[+] 1 host keşfedildi" in turkish
    assert "192.0.2.1 açık portlar için taranıyor ..." in turkish  # a message of the scanner itself
    assert "[-] CVE arama hatası (nginx 1.0): sorgu başarısız oldu (RuntimeError)." in turkish
    assert "[+] abcdef01 taraması kısmen tamamlandı." in turkish
    assert "[*] Zamanlanmış tarama atlandı (Site): web kontrolleri çevrimdışı modda devre dışı." in turkish
    assert len(english) == len(turkish) > 7
    assert [line for line in turkish if line in english] == ["    ├─ 80/tcp  http  nginx 1.0"]  # scanned data
    assert lines(None) == lines("xx") == english  # as it was logged: this scan was started in English
    assert [entry.get("host") for entry in wu._log_history if "Scanning 192.0.2.1" == entry["msg"][4:]] == ["192.0.2.1"]

    # The same entries over the event stream, which cannot send the header, and a line logged while it is open.
    everything = [entry["msg"] for entry in client.get("/api/log", headers={"X-App-Language": "tr"}).get_json()]
    assert stream_lines(client, "after=0&lang=tr", len(everything)) == everything
    assert [line for line in stream_lines(client, "after=0&lang=xx", len(everything)) if line] == english
    stream = client.get("/api/events?lang=tr", buffered=False)
    try:
        next(stream.response)  # a heartbeat: the stream is subscribed
        wu._log(job, builtins._("[-] No hosts found."))
        assert '"msg": "[-] Host bulunamad' in next(stream.response).decode()
    finally:
        stream.close()


@pytest.mark.unit
def test_a_web_check_that_was_cut_short_is_recognized_and_shown_in_turkish(turkish_server):
    """The coverage of a scan is read from the English text of its warnings, so the scan keeps that text."""
    from requests.exceptions import ConnectionError as Unreachable
    wu, client = turkish_server
    wu._log_history.clear()
    job = web_only_job(wu)
    job.language = "tr"
    with patch("autopwn_suite.web.webvuln.scoped_get", side_effect=Unreachable("no")), patch.object(wu, "_notify"):
        wu._run_scan(job)
    assert job.status == "partial"
    assert job.to_dict()["web_coverage"][0]["issues"] == [f"No reachable in-scope web endpoint on {SHOWN_TARGET}."]
    shown = {language: [entry["msg"] for entry in client.get("/api/log", headers={"X-App-Language": language}).get_json()] for language in ("en", "tr")}
    assert f"{SHOWN_TARGET} üzerinde kapsam içinde ulaşılabilen bir web uç noktası yok." in shown["tr"]
    assert f"No reachable in-scope web endpoint on {SHOWN_TARGET}." in shown["en"]
    assert "hunter2" not in str(shown) and "access_token" not in str(shown)


@pytest.mark.unit
def test_a_scheduled_scan_uses_the_language_of_the_dashboard_that_saved_the_schedule(turkish_server):
    wu, client = turkish_server
    english, turkish = {"X-App-Language": "en"}, {"X-App-Language": "tr"}
    profile = client.post("/api/profiles", json={"name": "Web", "scan_ports": False, "scan_web": True}).get_json()["id"]
    schedule = client.post("/api/schedules", headers=english, json={
        "name": "Site", "target": "https://example.com/", "profile_id": profile}).get_json()
    assert schedule["language"] == "en"

    class Stop(Exception):
        pass

    def fired():
        jobs = []
        with patch.object(wu.time, "sleep", side_effect=[None, Stop]), patch.object(wu, "_should_fire", return_value=True), \
             patch.object(wu.threading, "Thread", side_effect=lambda target, args, daemon: (jobs.append(args[0]), MagicMock())[1]), \
             pytest.raises(Stop):
            wu._scheduler_loop()
        wu._schedule_jobs.clear()
        return [job.language for job in jobs]

    assert fired() == ["en"]
    path = "/api/schedules/" + schedule["id"]
    assert client.put(path, headers=turkish, json={"name": "Site 2"}).get_json()["language"] == "tr"
    assert fired() == ["tr"]


@pytest.mark.unit
def test_a_database_update_reports_its_progress_in_the_language_of_the_dashboard_that_started_it(turkish_server):
    wu, client = turkish_server
    with patch.object(wu.threading, "Thread") as thread:
        assert client.post("/api/vulnerability-database/update", headers={"X-App-Language": "en"}).status_code == 202
    texts = []
    with patch.object(wu, "update_database", side_effect=lambda *_a: texts.append(builtins._("Vulnerability database ready"))):
        wu.i18n.use(None)
        thread.call_args.kwargs["target"](*thread.call_args.kwargs["args"])
    assert texts == ["Vulnerability database ready"]
