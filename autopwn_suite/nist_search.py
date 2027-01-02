# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from itertools import islice
from threading import Lock
from time import monotonic, sleep

from requests import get

from autopwn_suite import i18n
from autopwn_suite.cpe_match import find_affected
from autopwn_suite.text import printable
from autopwn_suite.vulnerability_categories import categorize, find_weaknesses

# Dashboard and scheduled scans are long-lived and run concurrently. A successful NVD answer is
# reused for CACHE_LIFETIME seconds, so CVEs published later are seen; the lock guards both
# dictionaries. An entry in `cache` without a timestamp counts as expired.
CACHE_LIFETIME = 3600
cache = {}
_cache_stored_at = {}
_cache_lock = Lock()
# Local database lookups at once; each scans every CVE description, and more workers measured no faster.
LOCAL_WORKERS = 4
_REPLACED = object()


def _cached(keyword):
    """Return the unexpired cached result for keyword, or None."""
    with _cache_lock:
        stored_at = _cache_stored_at.get(keyword)
        if keyword in cache and stored_at is not None and monotonic() - stored_at < CACHE_LIFETIME:
            return cache[keyword]
        cache.pop(keyword, None)
        _cache_stored_at.pop(keyword, None)
    return None


def _store(keyword, vulnerabilities):
    """Cache a complete result and drop every expired entry."""
    with _cache_lock:
        now = monotonic()
        for expired in [key for key, stored_at in _cache_stored_at.items() if now - stored_at >= CACHE_LIFETIME]:
            del _cache_stored_at[expired]
            cache.pop(expired, None)
        cache[keyword] = vulnerabilities
        _cache_stored_at[keyword] = now


@dataclass
class Vulnerability:
    title: str
    CVEID: str
    description: str
    severity: str
    severity_score: float
    details_url: str
    exploitability: float
    data_source: str = "online"
    database_updated_at: str = None
    weaknesses: tuple = ()
    affected: tuple = ()  # Vulnerable CPE matches (autopwn_suite.cpe_match.find_affected)

    def __post_init__(self):
        # The NVD, or a database copied from another machine, controls these texts, and they reach the console, the
        # dashboard and the API: one line each, without control or layout characters.
        for name in ("CVEID", "description", "severity", "details_url"):
            setattr(self, name, printable(getattr(self, name)))

    @property
    def categories(self) -> tuple:
        """The kinds of vulnerability this CVE is (see autopwn_suite.vulnerability_categories)."""
        return categorize(self.weaknesses, self.description)

    def __str__(self) -> str:
        return (
            f"Title : {self.title}\n"
            + f"CVE_ID : {self.CVEID}\n"
            + f"Description : {self.description}\n"
            + f"Severity : {self.severity} - {self.severity_score}\n"
            + f"Details : {self.details_url}\n"
            + f"Exploitability : {self.exploitability}"
        )


def _is_score(value) -> bool:
    """Whether a record's value is a CVSS score: a number from 0 to 10. JSON also carries NaN and Infinity, which
    are not scores and which a JSON response cannot hold."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 10


def FindVars(vuln: dict) -> tuple:
    CVE_ID = vuln["cve"]["id"]
    descriptions = vuln["cve"].get("descriptions", [])
    description = next((entry["value"] for entry in descriptions
                        if entry.get("lang") == "en" and entry.get("value")),
                       next((entry["value"] for entry in descriptions if entry.get("value")), ""))
    exploitability = 0.0
    severity_score = 0.0
    severity = "UNKNOWN"
    scored = False

    metrics = vuln["cve"].get("metrics")
    if metrics is not None and len(metrics) > 0:
        # In testing this appears to contain cvssMetricV31 and cvssMetricV2
        # Get a list of the score types and sort them in reverse order to get v3 first
        metrics_types = list(metrics.keys())
        metrics_types.sort(reverse=True)
        for score_type in metrics_types:
            entries = metrics[score_type]
            if not entries:
                continue
            entries = sorted(entries, key=lambda entry: entry.get("type") != "Primary")
            metric = next((entry for entry in entries
                           if _is_score(entry.get("cvssData", {}).get("baseScore"))), None)
            if metric is None:
                continue
            # Take severity and score from the same preferred metric. A valid
            # zero score must not be overwritten by an older CVSS version.
            if not scored:
                severity_score = metric["cvssData"]["baseScore"]
                severity = metric["cvssData"].get("baseSeverity", metric.get("baseSeverity", "UNKNOWN"))
                scored = True
            # CVSS v4 metrics carry no exploitabilityScore, and 0.0 would read as "not
            # exploitable": take it from the newest version that has one.
            if _is_score(metric.get("exploitabilityScore")):
                exploitability = metric["exploitabilityScore"]
                break

        if severity == "UNKNOWN" and severity_score > 0.0:
            if severity_score >= 9.0:
                severity = "CRITICAL"
            elif severity_score >= 7.0:
                severity = "HIGH"
            elif severity_score >= 4.0:
                severity = "MEDIUM"
            elif severity_score >= 0.1:
                severity = "LOW"

    details_url = "https://nvd.nist.gov/vuln/detail/" + CVE_ID

    return CVE_ID, description, severity, severity_score, details_url, exploitability


class VulnerabilityLookup:
    """One scan's provider selection: auto searches a fresh local database (see database_status), else NVD and
    falls back to the local database once; never updates the database itself."""

    def __init__(self, source="auto", database=None, *, lazy=False):
        if source not in ("auto", "online", "offline"):
            raise ValueError(_("Vulnerability source must be auto, online, or offline"))
        self.source = source
        self.database = database
        self.local = None
        self.advised = False  # Whether this scan was told that its local database needs an update
        # Whether auto chose the local database for its freshness, not because NVD failed or offline was asked.
        self.local_preferred = False
        if source == "auto":
            from autopwn_suite.vulnerability_db import database_status
            if database_status(database)["fresh"]:
                self.source = "offline"
                self.local_preferred = True
        if self.source == "offline" and not lazy:
            self._open_local()

    def _open_local(self):
        from autopwn_suite.vulnerability_db import OfflineDatabase
        if self.local is None:
            self.local = OfflineDatabase(self.database)
        self.source = "offline"

    def search(self, keyword, log, api_key=None):
        return self._find(keyword, log, api_key, "search", searchCVE)

    def search_cpe(self, product, log, api_key=None):
        """The CVEs whose applicability names an NVD CPE product (see searchCPE), from the same source."""
        return self._find(product, log, api_key, "search_cpe", searchCPE)

    def _find(self, keyword, log, api_key, method, online):
        if self.source == "offline":
            if self.local is None:
                self._open_local()
                log.logger(
                    "info",
                    _("Using local NVD database: {count} CVEs; updated {updated_at}.").format(
                        count=self.local.metadata["count"], updated_at=self.local.metadata["updated_at"]
                    ),
                )
            return self._search_local(method, keyword, log)
        try:
            return online(keyword, log, api_key, strict=True)
        except Exception:
            if self.source != "auto":
                raise
            from autopwn_suite.vulnerability_db import DatabaseUnavailable
            try:
                self._open_local()
            except DatabaseUnavailable as unavailable:
                raise DatabaseUnavailable(
                    _("NVD lookup failed and no local vulnerability database is available. Retry later, "
                    "use an NVD API key to avoid rate limits, or download the database with "
                    "--update-vuln-db while connected.")
                ) from unavailable
            log.logger("warning", _("NVD unavailable; using the local vulnerability database "
                       "updated {updated_at} for this scan.").format(updated_at=self.local.metadata['updated_at']))
            return self._search_local(method, keyword, log)

    def _advise(self, log):
        if not self.local.indexed and not self.advised:
            self.advised = True
            log.logger("warning", _(
                "The local vulnerability database was built by an earlier version and has no CPE product index, "
                "so scans find fewer CVEs. Update it (--update-vuln-db, or Settings in the dashboard) to add the "
                "index."))

    def _search_local(self, method, keyword, log):
        self._advise(log)
        return getattr(self.local, method)(keyword)

    def _each_local(self, function, items, log):
        items = iter(items)
        # The first lookup opens the database as it always has, so that its failure and the one-time messages
        # reach the caller from its own thread; the workers start once it is open.
        if self.local is None:
            for item in islice(items, 1):
                yield partial(function, self, item)
            if self.local is None:
                yield from (partial(function, self, item) for item in items)
                return
        self._advise(log)
        with ThreadPoolExecutor(LOCAL_WORKERS, initializer=i18n.use, initargs=(i18n.current(),)) as pool:
            pending = deque((pool.submit(self._in_worker, function, item), item)
                            for item in islice(items, LOCAL_WORKERS))
            while pending:
                future, item = pending.popleft()
                pending.extend((pool.submit(self._in_worker, function, later), later) for later in islice(items, 1))
                yield partial(self._worker_result, future, function, item)

    def _in_worker(self, function, item):
        """function(lookup, item) on a connection of this thread's own, or _REPLACED when that connection finds a
        database that an update put in place since this scan opened its own."""
        worker = VulnerabilityLookup("offline", self.local.path)
        try:
            if worker.local.metadata["updated_at"] != self.local.metadata["updated_at"]:
                return _REPLACED
            worker.advised = True
            return function(worker, item)
        finally:
            worker.close()

    def _worker_result(self, future, function, item):
        # A replaced database would mix two snapshots in one scan; the scan's own connection still reads its own.
        result = future.result()
        return function(self, item) if result is _REPLACED else result

    def close(self):
        if self.local is not None:
            self.local.close()


def each_lookup(lookup, function, items, log):
    """For each item, in order, a call that returns function(lookup, item) or raises what it raised. Local database
    lookups run LOCAL_WORKERS at a time ahead of the calls (SQLite releases the GIL while it scans), each on its own
    connection to the scan's snapshot; NVD lookups run one at a time when called, as its rate limit requires.
    `lookup` may also be None (NVD) or another object with its search methods; those run one at a time too."""
    if not isinstance(lookup, VulnerabilityLookup) or lookup.source != "offline":
        return (partial(function, lookup, item) for item in items)
    return lookup._each_local(function, items, log)


_REDIRECTS = (301, 302, 303, 307, 308)
_RETRY_LIMIT = 30  # Seconds; the NVD counts requests over 30 seconds, and a scan checks Stop only between lookups.


# The NVD accepts 5 requests in 30 seconds from an address without an API key, and 50 with one. All scans of the
# process share that, so their requests start at least this many seconds apart.
_REQUEST_INTERVAL = {False: 8, True: 0.7}
_last_request = {}  # Whether it has a key -> when the latest request starts, which can be in the future
_request_lock = Lock()


def _wait_for_turn(pause, keyed):
    """Sleep for `pause` seconds, or longer when other scans have already taken the next turns."""
    with _request_lock:
        now = monotonic()
        turn = max(now + pause, _last_request.get(keyed, float("-inf")) + _REQUEST_INTERVAL[keyed])
        _last_request[keyed] = turn
    sleep(turn - now)


def _retry_delay(response, attempt, pause) -> int:
    """Seconds to wait before the next try: what a rate-limit answer (429 or 403) asks for in Retry-After, when
    that is a whole number of seconds, otherwise a pause that doubles with each try; never more than _RETRY_LIMIT."""
    asked = response.headers.get("Retry-After") if response is not None and response.status_code in (403, 429) else None
    if isinstance(asked, str) and asked.isascii() and asked.isdigit() and len(asked) <= 6:
        return min(int(asked), _RETRY_LIMIT)
    return min(max(pause, 1) * 2 ** attempt, _RETRY_LIMIT)


def searchCVE(keyword: str, log, apiKey=None, *, strict=False, force_refresh=False) -> list[Vulnerability]:
    # https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=OpenSSH+8.8
    return _query({"keywordSearch": keyword}, keyword, keyword, log, apiKey, strict, force_refresh)


def searchCPE(product: str, log, apiKey=None, *, strict=False, force_refresh=False) -> list[Vulnerability]:
    """The CVEs whose applicability names an NVD CPE product (`cpe_match.product_queries`), of any part,
    vendor and version: https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:*:*:nginx"""
    return _query({"virtualMatchString": f"cpe:2.3:*:*:{product}"}, product, ("cpe", product), log, apiKey, strict,
                  force_refresh)


def _query(parameters, keyword, cache_key, log, apiKey, strict, force_refresh) -> list[Vulnerability]:
    """Every page of an NVD CVE API query, cached under `cache_key`; `keyword` names it in results and messages."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
    if apiKey:
        sleep_time = 0.1
        headers = {"apiKey": apiKey}
    else:
        sleep_time = 8
        headers = {}

    if not force_refresh:
        cached = _cached(cache_key)
        if cached is not None:
            return cached

    Vulnerabilities = []
    start_index = 0
    while True:
        page = None
        records = None
        last_error = None
        for tries in range(3):
            response = None
            try:
                _wait_for_turn(sleep_time, bool(apiKey))
                # Rejected CVEs are left out. A redirect is not followed: it would carry the apiKey header to
                # whatever host the Location names.
                response = get(url, params={**parameters, "noRejected": ""}, headers=headers, timeout=20,
                               allow_redirects=False)
                if response.status_code in _REDIRECTS:
                    raise ValueError("NVD answered with a redirect")
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
                    raise ValueError("NVD response has no vulnerabilities array")
                total = data.get("totalResults", start_index + len(data["vulnerabilities"]))
                if not isinstance(total, int) or total < 0:
                    raise ValueError("NVD response has invalid totalResults")
                if data.get("startIndex", start_index) != start_index:
                    raise ValueError("NVD returned the wrong result page")
                if not data["vulnerabilities"] and start_index < total:
                    raise ValueError("NVD returned an empty page before all results")
                records = data["vulnerabilities"]
            except Exception as error:
                last_error = error
                if response is not None and response.status_code in (403, 429):
                    log.logger(
                        "error",
                        _("Requests are being rate limited by NIST API, please get a NIST API key to prevent this."),
                    )
                if tries < 2:
                    sleep(_retry_delay(response, tries, sleep_time))
            else:
                break
        if records is not None:
            try:  # outside the tries: a record of the wrong shape fails the same way every time
                page = [Vulnerability(keyword, *FindVars(vuln), weaknesses=find_weaknesses(vuln),
                                      affected=find_affected(vuln)) for vuln in records]
            except Exception as error:
                last_error = error
        if page is None:
            if strict:
                raise RuntimeError(_("NVD lookup failed for {keyword}").format(keyword=keyword)) from last_error
            log.logger(
                "warning",
                _("NVD lookup failed for {keyword}; vulnerability coverage is incomplete.").format(keyword=keyword),
            )
            return []
        Vulnerabilities.extend(page)
        start_index += len(page)
        if start_index >= total:
            break
        parameters["startIndex"] = start_index

    _store(cache_key, Vulnerabilities)
    return Vulnerabilities
