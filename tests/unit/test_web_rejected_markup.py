# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""A page that the HTML parser refuses is reported as incompletely analysed and never ends the web checks.

Whether html.parser refuses a marked section such as `<![DATA[` depends on the Python patch version (3.11.9 does,
3.11.18 does not), and so does the ValueError that Beautiful Soup lets through for `&#0f` at the end of a page (3.14.4
raises it, 3.11.9 does not), so these tests make the parser raise: they fail on every version without the handling.
"""
from html.parser import HTMLParser
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest

from autopwn_suite.web.content import inspect_content
from autopwn_suite.web.crawler import crawl, link_finder
from autopwn_suite.web.options import CHECKS
from autopwn_suite.web.probes import check_host_headers
from autopwn_suite.web.runtime import ScanContext
from autopwn_suite.web.webvuln import webvuln
from autopwn_suite.web.xss import XSSScanner

pytestmark = pytest.mark.unit
REJECTED = "<![DATA[ x ]]>"
HTML = {"Content-Type": "text/html"}


@pytest.fixture(autouse=True, params=[AssertionError, ValueError])
def parser_that_refuses_the_section(request, monkeypatch):
    feed = HTMLParser.feed

    def refuse(self, data):
        if REJECTED in data:
            raise request.param("unknown status keyword 'DATA' in marked section")
        feed(self, data)

    monkeypatch.setattr(HTMLParser, "feed", refuse)


def assert_one_note(log, url):
    [call] = log.logger.call_args_list
    assert call.args[0] == "warning" and f" {url} " in call.args[1] and "coverage is incomplete" in call.args[1]


def test_the_crawler_reports_the_page_and_goes_on_with_the_others(web_response):
    pages = {"http://example.com/": '<a href="/bad">1</a><a href="/good">2</a>',
             "http://example.com/bad": '<a href="/lost">3</a>' + REJECTED, "http://example.com/good": '<a href="/found">4</a>'}
    context = ScanContext("http://example.com/", MagicMock(), controls={"speed": 5})
    with patch("autopwn_suite.web.crawler.get", side_effect=lambda url, **_: web_response(pages.get(url, ""), url=url, headers=HTML)), context.activate():
        urls = crawl("http://example.com/", MagicMock())
    assert urls == {"http://example.com" + path for path in ("/", "/bad", "/good", "/found")}
    [issue] = context.issues
    assert "http://example.com/bad" in issue and "coverage is incomplete" in issue
    assert "http://example.com/bad" not in context.state["crawl"]  # read again on a resume


def test_the_crawler_reports_the_page_without_a_scan_context(web_response):
    log = MagicMock()
    with patch("autopwn_suite.web.crawler.get", return_value=web_response(REJECTED, headers=HTML)):
        assert link_finder("http://example.com/", log) == set()
    assert_one_note(log, "http://example.com/")


@pytest.mark.parametrize("status, body, kind", [
    (200, "<title>phpinfo()</title>PHP Version 8", "DEBUG_DISCLOSURE"),
    (500, 'Traceback (most recent call last):\n  File "app.py"', "ERROR_DISCLOSURE"),
])
def test_the_content_checks_that_need_no_parser_still_run(web_response, status, body, kind):
    log = MagicMock()
    context = ScanContext("http://example.com/", log)
    with context.activate():
        results = inspect_content("http://example.com/", web_response(body + REJECTED, status=status, headers=HTML), MagicMock())
    assert [result["type"] for result in results] == [kind]
    if status == 200:  # an error page is not parsed
        assert_one_note(log, "http://example.com/")


def test_host_header_probes_still_read_the_redirect(web_response):
    def respond(location):
        client = MagicMock()
        client.send.side_effect = lambda url, headers: web_response(
            REJECTED, status=302, headers=HTML | ({"Location": f"http://{next(iter(headers.values()))}/"} if location else {}))
        return client, check_host_headers(client, "http://example.com/", MagicMock())

    assert [result["parameter"] for result in respond(True)[1]] == ["Host", "X-Forwarded-Host"]
    client, results = respond(False)
    assert results == []
    assert all("http://example.com/ " in call.args[1] and "coverage is incomplete" in call.args[1] for call in client.log.logger.call_args_list)
    assert client.log.logger.called


def test_a_reflection_in_the_page_is_reported_as_unchecked_and_checked_again_on_a_resume(web_response):
    def reflect(url, **_):
        return web_response(parse_qs(urlsplit(url).query)["q"][0] + REJECTED, url=url, headers=HTML)

    context = ScanContext("http://example.com/", MagicMock(), controls={"speed": 5})
    with patch("autopwn_suite.web.xss.get", side_effect=reflect), context.activate():
        assert XSSScanner(MagicMock(), MagicMock()).test_xss("http://example.com/?q=1") == []
    [issue] = context.issues  # one note, not one for each payload
    assert "http://example.com/?q=REDACTED" in issue and "coverage is incomplete" in issue
    assert context.state["tasks"] == {}


def test_a_scan_of_such_a_site_ends_as_partial_with_the_results_of_every_stage(web_response):
    def respond(*args, **_):
        return web_response("<title>phpinfo()</title>PHP Version 8" + REJECTED, url=args[-1], headers=HTML)

    summary = {}
    targets = [f"autopwn_suite.web.{module}" for module in ("webvuln.get", "crawler.get", "dirbust.get", "xss.get", "http.request")]
    patches = [patch(target, side_effect=respond) for target in targets]
    for item in patches:
        item.start()
    try:
        results = webvuln("http://example.com/?q=1", MagicMock(), MagicMock(), on_complete=summary.update,
                          controls={"speed": 5, "checks": {name: name in ("headers", "xss", "errors", "directories", "host_headers") for name in CHECKS}})
    finally:
        for item in patches:
            item.stop()
    assert {"WEB_CONFIG", "DEBUG_DISCLOSURE"} <= {result["type"] for result in results}
    assert summary["status"] == "partial"
    assert summary["issues"] and not any("Web checks failed" in issue for issue in summary["issues"])
