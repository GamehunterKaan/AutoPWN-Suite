# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from unittest.mock import MagicMock, Mock

import pytest
from requests.exceptions import RequestException, TooManyRedirects

from autopwn_suite.web.crawler import link_finder
from autopwn_suite.web.http import same_origin, scoped_get
from autopwn_suite.web.poc_runtime import verify_plan
from autopwn_suite.web.transport import read_response
from autopwn_suite.web.webvuln import webvuln


@pytest.mark.unit
@pytest.mark.parametrize("destination", ["https://external.com/x", "//external.com/x", "http://example.com:8080/x", "http://user:pass@example.com/x", "file:///etc/passwd", "https://example.com/x", "http://[broken", "http://example.com:0/", "http://@example.com/"])
def test_redirect_is_validated_before_any_out_of_scope_request(web_response, destination):
    get = Mock(return_value=web_response(status=302, headers={"Location": destination}))
    with pytest.raises(RequestException):
        scoped_get(get, "http://example.com/")
    get.assert_called_once()


@pytest.mark.unit
def test_same_origin_redirect_and_initial_https_upgrade(web_response):
    get = Mock(side_effect=[web_response(status=301, headers={"Location": "https://example.com/app/"}),
                           web_response(status=302, headers={"Location": "page"}), web_response("ok", url="https://example.com/app/page")])
    assert scoped_get(get, "http://example.com/", allow_upgrade=True).text == "ok"
    assert [call.args[0] for call in get.call_args_list] == ["http://example.com/", "https://example.com/app/", "https://example.com/app/page"]


@pytest.mark.unit
def test_redirect_loop_and_limit(web_response):
    get = Mock(return_value=web_response(status=302, headers={"Location": "/"}))
    with pytest.raises(TooManyRedirects):
        scoped_get(get, "http://example.com/")
    get.assert_called_once()
    get = Mock(side_effect=[web_response(status=302, headers={"Location": f"/{i}"}) for i in range(5)])
    with pytest.raises(TooManyRedirects):
        scoped_get(get, "http://example.com/")
    assert get.call_count == 4


@pytest.mark.unit
def test_effective_ports_and_host_case_define_origin():
    assert same_origin("https://EXAMPLE.com/", "https://example.com:443/path")
    assert not same_origin("http://example.com/", "https://example.com/")
    assert not same_origin("http://example.com/", "http://example.com.evil/x")


@pytest.mark.unit
def test_bounded_response_closes_connection_and_retains_only_prefix(web_response):
    from autopwn_suite.web.http import bounded_request
    response = web_response("abcd" * 5000)
    get = Mock(return_value=response)
    result = bounded_request(get, "http://example.com/file", max_bytes=10000)
    assert result.content == b"abcd" * 2500
    assert result.autopwn_truncated
    assert get.call_args.kwargs["stream"] is True
    response.raw.release_conn.assert_called()


@pytest.mark.unit
def test_bounded_reader_releases_connection_on_stream_error(web_response):
    from autopwn_suite.web.http import bounded_request
    response = web_response()
    response.iter_content = Mock(side_effect=RequestException("broken stream"))
    with pytest.raises(RequestException):
        bounded_request(Mock(return_value=response), "http://example.com/")
    response.raw.release_conn.assert_called()


@pytest.mark.unit
@pytest.mark.parametrize("content_type", ["text/html; charset", "text/html; charset="])
def test_a_page_with_a_malformed_content_type_does_not_end_the_web_checks(content_type):
    """Regression (#220): Requests 2.33.0 raised AttributeError, which is not a RequestException, on `charset` without `=`."""
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(b'<html><a href="/next">next</a></html>')

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        assert url + "next" in link_finder(url, MagicMock())
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def charset_site():
    """A loopback site; the charset of a page's Content-Type is what `charset_for(path)` returns."""
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=" + self.server.charset_for(self.path))
            self.end_headers()
            self.wfile.write('<html><a href="/ürün?id=1">next</a></html>'.encode(self.server.body_encoding))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    server.body_encoding = "utf-8"
    server.url = f"http://127.0.0.1:{server.server_port}/"
    Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.unit
@pytest.mark.parametrize("charset", ["undefined", "idna", "punycode", "unicode_escape", "a\x00b", "nope", ""])
def test_a_charset_that_is_not_a_web_encoding_is_read_as_utf_8(charset_site, charset):
    """Regression (AUTOPWN-SA-2026-026): decoding with Python's `undefined` or `idna` codec raised UnicodeError and a name with a
    NUL ValueError, neither a RequestException, and `punycode` takes time quadratic in the size of the page."""
    charset_site.charset_for = lambda path: charset
    assert "/ürün" in read_response(None, "GET", charset_site.url).text
    assert any("id=1" in url for url in link_finder(charset_site.url, MagicMock()))


@pytest.mark.unit
@pytest.mark.parametrize("charset", ["utf-8", "ISO-8859-9", "windows-1254", "utf-16", "utf-16-le"])
def test_a_web_encoding_in_the_content_type_is_kept(charset_site, charset):
    charset_site.charset_for = lambda path: charset
    charset_site.body_encoding = charset
    response = read_response(None, "GET", charset_site.url)
    assert response.encoding == charset
    assert "/ürün" in response.text


@pytest.mark.unit
def test_an_unusable_charset_only_in_the_answers_to_probes_does_not_end_the_web_checks(charset_site):
    """The crawler reads usable pages here, so the unusable charset first reaches the other checks."""
    probed = []

    def charset_for(path):
        if "?" not in path or path.endswith("?id=1"):
            return "utf-8"
        probed.append(path)
        return "idna"

    charset_site.charset_for = charset_for
    webvuln(charset_site.url, MagicMock(), MagicMock(), controls={"speed": 5, "max_pages": 2})
    assert probed


@pytest.mark.unit
def test_a_replayed_check_reads_a_page_with_an_unusable_charset(charset_site):
    charset_site.charset_for = lambda path: "idna"
    result = verify_plan({"strategy": "response", "kind": "WEB_CONFIG", "evidence": "X-Content-Type-Options is missing or is not nosniff",
                          "target": charset_site.url, "verify_tls": True, "requests": [{"method": "GET", "url": charset_site.url}]})
    assert result["status"] == "reproduced"
