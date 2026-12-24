# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The `--output-type sarif` report: the JSON report of a CLI or daemon scan as a SARIF 2.1.0 log."""
import hashlib
import json
from re import fullmatch
from re import sub as re_sub
from urllib.parse import quote, unquote, unquote_to_bytes, urlsplit

from autopwn_suite import __version__
from autopwn_suite.text import printable
from autopwn_suite.web.details import describe_finding

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
REPOSITORY = "https://github.com/GamehunterKaan/AutoPWN-Suite"
# GitHub reads only these three levels. A severity that is not known stays at SARIF's default, "warning".
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "none": "note"}
DESCRIPTION_LIMIT = 1024  # GitHub's limit for the short and full description of a rule


def _plain(text) -> str:
    """SARIF reads `[text](target)` in a message as a link; a scanned host or a CVE record must not be able to write one."""
    return str(text).replace("](", "] (")


def _segment(text) -> str:
    """One percent-encoded path segment, whether or not `text` was encoded already."""
    return quote(unquote_to_bytes(text.encode("utf-8", "replace")), safe="")


def _location(host, port, protocol, path, name, kind) -> dict:
    """A network finding has no source file, but GitHub needs an artifact URI and refuses an absolute one whose scheme
    is not the checkout's. So the URI is the relative path `host/protocol/port[/path]`, and `name` is the real address."""
    parts = [host, protocol, str(port) if port else "", *path.split("/")]
    # A dot segment would make a consumer that resolves the path leave the host.
    uri = "/".join(part for part in map(_segment, parts) if part not in ("", ".", ".."))
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}},
            "logicalLocations": [{"fullyQualifiedName": name, "kind": kind}]}


def _result(rule_id, severity, message, location, fingerprint, properties) -> dict:
    # GitHub tracks an alert across scans by this key alone; it could only derive one from a source file.
    return {"ruleId": rule_id, "level": LEVELS.get(severity, "warning"), "message": {"text": _plain(message)},
            "locations": [location], "partialFingerprints": {"primaryLocationLineHash": fingerprint},
            "properties": {"severity": severity, **properties}}


def _cve_rule(cve) -> dict:
    description = _plain(cve["description"] or cve["cve"])
    short = description if len(description) <= DESCRIPTION_LIMIT else description[:DESCRIPTION_LIMIT - 3] + "..."
    rule = {"id": cve["cve"], "shortDescription": {"text": f"Possible vulnerability {cve['cve']}"},
            "fullDescription": {"text": short}, "help": {"text": description},
            "properties": {"tags": ["security", *cve["categories"]]}}
    if fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve["cve"]):
        rule["helpUri"] = "https://nvd.nist.gov/vuln/detail/" + cve["cve"]
    if cve["cvss"]:  # 0 stands for a CVE without a score
        rule["properties"]["security-severity"] = f"{cve['cvss']:.1f}"
    return rule


def _cve_result(host, port, cve) -> dict:
    address = f"[{host}]" if ":" in host else host
    service = f"{address}:{cve['port']}/{cve['protocol']}"
    product = " ".join(str(port[key]) for key in ("product", "version") if port.get(key)) or cve["keyword"]
    score = f", CVSS {cve['cvss']}" if cve["cvss"] else ""
    identity = json.dumps([cve["cve"], host, cve["port"], cve["protocol"]])
    return _result(
        cve["cve"], cve["severity"],
        f"{cve['cve']} ({cve['severity']}{score}) possibly affects {product} on {service}. {cve['description']}".rstrip(),
        _location(host, cve["port"], cve["protocol"], "", service, "service"),
        hashlib.sha256(identity.encode()).hexdigest()[:24],
        {key: cve[key] for key in ("keyword", "data_source", "database_updated_at") if cve[key]})


def _web_fingerprint(finding) -> str:
    """The same key for the same finding in every scan. `finding["id"]` is not: it covers the probed URL, and the XSS,
    redirect and boolean SQL probes put a random value in the tested parameter, the directory check one in a path."""
    def name(text):  # the finding holds the printable name, its URL the percent-encoded one
        return printable(unquote(text))

    parameter = finding.get("parameter")
    base, question, query = finding["url"].partition("?")
    base = re_sub(r"__autopwn_missing_[0-9a-f]{24}", "__autopwn_missing_", base)
    if parameter:
        pairs = [pair.partition("=") for pair in query.split("&")]
        query = "&".join(key + equals + ("" if name(key) == name(parameter) else value) for key, equals, value in pairs)
    identity = json.dumps([finding["type"], base + question + query, parameter, finding.get("evidence")])
    return hashlib.sha256(identity.encode()).hexdigest()[:24]


def _web_rule(finding) -> dict:
    details = describe_finding(finding)
    tags = ["security", "web"]
    if details["cwe"]:
        tags.append("external/cwe/" + details["cwe"].lower())
    # Web findings carry no CVSS score, so the rule states no security-severity.
    return {"id": finding["type"], "shortDescription": {"text": details["title"]},
            "fullDescription": {"text": f"{details['detection']} {details['impact']}"},
            "help": {"text": f"{details['remediation']} {details['limitations']}"},
            "helpUri": details["references"][-1]["url"],  # the CWE entry, else the OWASP testing guide
            "properties": {"tags": tags}}


def _web_result(finding) -> dict:
    url = finding["url"]
    try:
        parts = urlsplit(url)
        host, port, path = parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme), parts.path
    except ValueError:
        host = None
    if not host:
        host, port, path = finding["host"], None, ""
    severity = finding.get("severity", "unknown")
    parameter = f", parameter {finding['parameter']}" if finding.get("parameter") else ""
    evidence = f": {finding['evidence']}" if finding.get("evidence") else ""
    return _result(
        finding["type"], severity, f"{describe_finding(finding)['title']} at {url}{parameter}{evidence}",
        _location(host, port, "tcp", path, url, "endpoint"), _web_fingerprint(finding),
        {key: finding[key] for key in ("confidence", "observed_at") if finding.get(key)})


def _notifications(report):
    """Why the report may miss findings, so that an empty result list is not read as a clean scan."""
    if report["error"]:
        yield "error", report["error"]
    for host in report["hosts"]:
        if host["scan_status"] != "completed" or host["lookup_status"] == "partial":
            yield "warning", f"{host['ip']}: scan {host['scan_status']}, CVE lookup {host['lookup_status']}"
    for row in report["web_coverage"]:
        if row["status"] != "completed":
            yield "warning", " ".join([f"{row['endpoint']}: web checks {row['status']}.", *map(str, row.get("issues", []))])


def sarif_log(report) -> dict:
    """Convert the report of `CliScanJob.finish`. Its target is redacted and an exception is only named by its class."""
    rules, indexes, results = [], {}, []

    def add(rule, result):
        if rule["id"] not in indexes:
            indexes[rule["id"]] = len(rules)
            rules.append(rule)
        results.append(result | {"ruleIndex": indexes[rule["id"]]})

    for host in report["hosts"]:
        found = [(port, cve) for port in host["ports"] for cve in port["vulnerabilities"]]
        found += [({}, cve) for cve in host.get("unmapped_vulnerabilities", [])]
        for port, cve in found:
            add(_cve_rule(cve), _cve_result(host["ip"], port, cve))
    for finding in report["web_findings"]:
        add(_web_rule(finding), _web_result(finding))
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AutoPWN Suite", "version": __version__, "informationUri": REPOSITORY,
                            "rules": rules}},
        "invocations": [{"executionSuccessful": report["status"] != "error",
                         "startTimeUtc": report["started_at"], "endTimeUtc": report["finished_at"],
                         "toolExecutionNotifications": [{"level": level, "message": {"text": _plain(text)}}
                                                        for level, text in _notifications(report)]}],
        "results": results,
        "properties": {"scan_id": report["id"], "target": report["target"], "status": report["status"]}}]}
