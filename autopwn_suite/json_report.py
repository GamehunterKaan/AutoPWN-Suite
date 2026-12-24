# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The `--output-type json` report of a CLI or daemon scan: the dashboard's record of a scan, filled by the CLI.
The SARIF report is made from it (autopwn_suite/sarif_report.py)."""
from functools import partial
from uuid import uuid4

from autopwn_suite.scanner import HostTimedOut, PortScanFailed
from autopwn_suite.searchvuln import GenerateKeyword, port_cpes
from autopwn_suite.web.runtime import redact_target
from autopwn_suite.web_ui import ScanJob, cve_finding, record_ports


class CliScanJob(ScanJob):
    def __init__(self, target, config: dict):
        """`target` is one target or the list of a host file. `config` is exported, so it must hold no API key."""
        shown = [redact_target(item) for item in target] if isinstance(target, list) else redact_target(target)
        super().__init__(str(uuid4()), target, {"target": shown, **config})

    @property
    def public_target(self) -> str:
        shown = self.config["target"]
        return ", ".join(shown) if isinstance(shown, list) else shown

    def to_full_dict(self) -> dict:
        # The dashboard's keys, but only the dashboard can resume a scan.
        return super().to_full_dict() | {"can_resume": False, "resume_web_options": None}

    def record_scan(self, scan_result, target, hosts, rows, scan_vulns):
        """Record the hosts Nmap returned for one target and their open ports (the rows of AnalyseScanResults)."""
        if not hosts:
            self.get_or_create_host(target)
            self.mark_host_done(target, "not_observed")
        for host in hosts:
            # A host scanned again is looked up again, and an earlier failure no longer describes it.
            self.get_or_create_host(host).update(vulns=[], scan_status="scanning")
            record_ports(self, scan_result, host, [row for row in rows if row[0] == host], scan_vulns)
            if HostTimedOut(scan_result[host]):
                self.mark_host_done(host, "partial")

    def record_failed_scan(self, target):
        """Record a target that Nmap could not scan; the scan continues with the next one."""
        self.get_or_create_host(target)
        self.mark_host_done(target, "error")

    def record_cves(self, scan_result, host, keyword, cves):
        """Record the CVEs found for one keyword under every port of the host that the keyword was searched for."""
        record = self.get_or_create_host(host)
        for port in record["ports"]:
            cpes = port_cpes(scan_result, host, port["protocol"], port["port"])
            if GenerateKeyword(str(port["product"]), str(port["version"]), cpes) == keyword:
                record["vulns"].extend(cve_finding(cve, keyword, port) for cve in cves)

    def lookup_callbacks(self, scan_result, host) -> dict:
        """The SearchSploits arguments that record its results. The lookup counts as partial until finish_lookup."""
        self.get_or_create_host(host)["lookup_status"] = "partial"
        self._skipped_lookups = []
        return {"on_found": partial(self.record_cves, scan_result, host), "on_skipped": self._skipped_lookups.append}

    def finish_lookup(self, host):
        """The host's lookup ended without an exception; it is complete unless a keyword was skipped."""
        if not self._skipped_lookups:
            self.get_or_create_host(host)["lookup_status"] = "completed"

    def web_callbacks(self, host, endpoint) -> dict:
        """The webvuln arguments that record its findings and coverage. Without a port scan the host is the target as typed."""
        host = redact_target(host)
        self.get_or_create_host(host)
        return {"on_finding": partial(self.add_web_finding, host, endpoint),
                "on_complete": partial(self.add_web_coverage, host, endpoint)}

    def finish(self, failure=None) -> dict:
        """End the scan and return its report. The text of an exception can quote a secret, so only its class is kept."""
        # A failed port scan is raised after the last target, so the hosts still "scanning" were scanned to the end.
        aborted = failure is not None and not isinstance(failure, PortScanFailed)
        for host in self.hosts_list():
            if host["scan_status"] == "scanning":
                self.mark_host_done(host["ip"], "error" if aborted else host.get("web_status", "completed"))
        if failure:
            self.mark_error(f"Scan aborted ({type(failure).__name__})" if aborted else "Port scan failed for one or more targets")
        else:
            complete = all(host["scan_status"] == "completed" and host.get("web_status", "completed") == "completed"
                           and host.get("lookup_status") != "partial"
                           for host in self.hosts_list())
            self.mark_done("completed" if complete else "partial")
        return self.to_full_dict()
