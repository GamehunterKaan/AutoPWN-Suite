# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Identify reflected payloads in active HTML contexts, without executing JS."""

from random import choices
from string import ascii_letters

from bs4 import ParserRejectedMarkup, Tag
from requests import get
from requests.exceptions import RequestException

from autopwn_suite.i18n import N_
from autopwn_suite.web.crawler import _coverage_note
from autopwn_suite.web.findings import emit, finding
from autopwn_suite.web.http import is_html, parse_html, scoped_get
from autopwn_suite.web.query import parameter_indexes, probe_url, query_parts
from autopwn_suite.web.runtime import begin_parameter, finish_parameter, parameter_done


def _active_code(markup, marker):
    """Yield (context, code) for each inline script and on* attribute holding the marker outside an inactive element."""
    soup = parse_html(markup)
    # Walk the tree once, in document order, and do not enter an inactive element: asking every element for its
    # ancestors costs the page's depth each, which is quadratic on the deeply nested page a target controls.
    pending = list(reversed(soup.contents))
    while pending:
        node = pending.pop()
        if not isinstance(node, Tag):
            continue
        if node.name == "script" and not node.has_attr("src"):
            kind = node.get("type", "").lower().strip()
            if kind in ("", "module", "text/javascript", "application/javascript") and marker in node.get_text():
                yield "script element", node.get_text()
        for name, value in node.attrs.items():
            if name.lower().startswith("on") and isinstance(value, str) and marker in value:
                yield "HTML event handler", value
        if node.name not in ("textarea", "title", "style", "xmp", "noscript", "template"):
            pending.extend(reversed(node.contents))


def _raw_markup(payload):
    """The payload up to its own trailing </script>, which ends an inline script the payload is reflected into."""
    return payload[:-len("</script>")] if payload.lower().endswith("</script>") else payload


def reflection_context(response, payload, marker):
    if not is_html(response) or payload not in response.text:
        return None
    # Only the script or handler the payload created counts: its code is the payload's own. An escaped copy in a
    # script (a JSON state object) holds the marker too, while the raw copy may sit where it runs nothing.
    code = next((found for _, found in _active_code(payload, marker)), payload).strip()
    # A payload reflected raw inside an existing inline script creates no element of its own, but its raw markup
    # (quotes, </script>) lets it break out of that script. An escaped copy never holds the raw markup.
    markup = _raw_markup(payload)
    return next((context for context, found in _active_code(response.text, marker)
                 if found.strip() == code or (context == "script element" and markup in found)), None)


class XSSScanner:
    def __init__(self, log, console) -> None:
        self.log = log
        self.console = console
        self.tested_urls = set()
        self.findings = []
        self.xss_test = [
            "<script>alert('PAYLOAD')</script>",
            "<img src=x onerror=\"alert('PAYLOAD')\">",
            "\"><svg onload=\"alert('PAYLOAD')\"></svg>",
            "</textarea><script>alert('PAYLOAD')</script>",
        ]

    def exploit_xss(self, base_url, url_params):
        original = f"{base_url}?{'&'.join(url_params)}"
        found = []
        for index in parameter_indexes(url_params):
            if (original, index) in self.tested_urls or parameter_done("xss", original, index):
                continue
            revision = begin_parameter()
            self.tested_urls.add((original, index))
            for test in self.xss_test:
                marker = "".join(choices(ascii_letters, k=16))
                payload = test.replace("PAYLOAD", marker)
                test_url = probe_url(base_url, url_params, index, payload)
                try:
                    context = reflection_context(scoped_get(get, test_url), payload, marker)
                except RequestException:
                    self.log.logger("error", N_("Connection error raised on: {url}, skipping").format(url=test_url))
                    break
                except ParserRejectedMarkup:
                    _coverage_note(self.log, N_("Unable to parse the HTML of {url} in the reflected XSS check; coverage is incomplete.").format(url=original))
                    continue
                if context:
                    result = finding("XSS", test_url, f"Unescaped reflection in {context}; browser execution not verified",
                                     parameter=url_params[index].split("=", 1)[0], severity="medium",
                                     reproduction={"strategy": "xss_reflection", "marker": marker, "payload": payload,
                                                   "requests": [{"url": test_url, "role": "probe"}]})
                    found.append(result)
                    emit(self.console, result)
                    break
            finish_parameter("xss", original, index, revision)
        self.findings.extend(found)
        return found

    def test_xss(self, url):
        base_url, params = query_parts(url)
        return self.exploit_xss(base_url, params) if params else []
