# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Anonymous diagnostic HTTP with bounded network reads (also embedded in PoCs)."""

import codecs
import errno
import os
import re
import select
import socket
import ssl
import threading
import time
from functools import lru_cache

import requests
from requests.adapters import DEFAULT_CA_BUNDLE_PATH, HTTPAdapter
from requests.auth import AuthBase
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NameResolutionError, NewConnectionError
from urllib3.util.connection import allowed_gai_family

# Python's names of the common web encodings, which a page may declare. The page is untrusted, and Python also has codecs such as idna
# or unicode_escape that are not encodings of web pages.
WEB_CODECS = re.compile(r"utf-8|iso8859-\d+|cp(?:125\d|874|932|949)|koi8-[ru]|tis-620|gb2312|gbk|gb18030|big5(?:hkscs)?|euc_jp|shift_jis|iso2022_jp|euc_kr")


class AnonymousAuth(AuthBase):
    """Never attach operator credentials to diagnostic requests."""

    def __call__(self, prepared):
        for name in ("Authorization", "Cookie", "Proxy-Authorization"):
            prepared.headers.pop(name, None)
        return prepared


class RequestCancelled(requests.RequestException):
    pass


def _wait(connection, writing):
    """Wait up to 50 ms until the connection is readable, or (writing) writable or failed.

    select() raises ValueError for a descriptor of 1024 or more on Linux and macOS, which a dashboard with many
    open sockets reaches, so those fall back to poll().
    """
    try:
        if writing:
            _, writable, exceptional = select.select([], [connection], [connection], .05)
            return bool(writable or exceptional)
        return bool(select.select([connection], [], [], .05)[0])
    except ValueError:
        if not hasattr(select, "poll"):
            raise
    poller = select.poll()
    poller.register(connection, select.POLLOUT if writing else select.POLLIN)
    return bool(poller.poll(50))


class _RequestDeadline:
    """Interrupt active socket I/O, including headers, TLS and partial chunks.

    A duplicate keeps ownership across SSL's replacement of the original socket.
    Only the calling thread runs Requests; the joined watchdog never reads it.
    OS name resolution is outside this network-I/O deadline.
    """

    def __init__(self, timeout, should_stop):
        self.expires = time.monotonic() + timeout
        self.should_stop = should_stop or (lambda: False)
        self.done = threading.Event()
        self.lock = threading.Lock()
        self.sockets = []
        self.reason = None
        self.watcher = threading.Thread(target=self._watch, name="autopwn-http-deadline", daemon=True)

    def _watch(self):
        while not self.done.wait(min(.05, max(0, self.expires - time.monotonic()))):
            reason = "cancelled" if self.should_stop() else "timeout" if time.monotonic() >= self.expires else None
            if reason:
                with self.lock:
                    self.reason = reason
                    for connection in self.sockets:
                        try:
                            connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                return

    def check(self):
        if self.reason == "cancelled" or self.should_stop():
            raise RequestCancelled("Web request stopped")
        if self.reason == "timeout" or time.monotonic() >= self.expires:
            raise requests.Timeout("Web request network deadline exceeded")

    def track(self, connection):
        with self.lock:
            self.check()
            self.sockets.append(connection.dup())

    def __enter__(self):
        self.check()
        self.watcher.start()
        _current.deadline = self
        return self

    def __exit__(self, *_):
        _current.deadline = None
        self.done.set()
        self.watcher.join()
        for connection in self.sockets:
            connection.close()


# The request that this thread runs. TLS contexts are shared between requests, so a handshake finds its deadline here.
_current = threading.local()


class _DeadlineTLS(ssl.SSLContext):
    def wrap_socket(self, sock, **kwargs):
        deadline = _current.deadline
        handshake = kwargs.pop("do_handshake_on_connect", True)
        secure = super().wrap_socket(sock, do_handshake_on_connect=False, **kwargs)
        try:
            if handshake:
                timeout = secure.gettimeout()
                secure.setblocking(False)
                while True:
                    deadline.check()
                    try:
                        secure.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        _wait(secure, False)
                    except ssl.SSLWantWriteError:
                        _wait(secure, True)
                secure.settimeout(timeout)
            return secure
        except BaseException:
            secure.close()
            raise


def _tls_context():
    context = _DeadlineTLS(ssl.PROTOCOL_TLS_CLIENT)
    # urllib3 applies cert_reqs and performs hostname matching. Preserve
    # Requests' CA/cert parameters while making only the handshake pollable.
    context.check_hostname = False
    context.hostname_checks_common_name = False
    return context


@lru_cache(maxsize=4)
def _verifying_context(location, _stamp):
    """A context that trusts the CAs at this location. Reading a whole CA bundle takes far longer than a request, so
    verified requests share the context until the file changes. Unverified ones never get this context."""
    context = _tls_context()
    if os.path.isdir(location):
        context.load_verify_locations(capath=location)
    else:
        context.load_verify_locations(cafile=location)
    return context


class _DeadlineAdapter(HTTPAdapter):
    def __init__(self, deadline):
        # Pool classes are instance-local: unrelated HTTP clients are untouched.
        class TrackedConnection:
            def _new_conn(self):
                # urllib3's blocking connect can spend the full timeout on each
                # resolved address. Poll nonblocking connects against one budget.
                try:
                    addresses = socket.getaddrinfo(self._dns_host, self.port, allowed_gai_family(), socket.SOCK_STREAM)
                except (socket.gaierror, UnicodeError) as error:  # an empty or over-long label fails IDNA here, not in urllib3
                    raise NameResolutionError(self.host, self, error) from error
                error = OSError("No target addresses resolved")
                pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR, 10035, 10036, 10037}
                for family, kind, protocol, _, address in addresses:
                    deadline.check()
                    connection = None
                    try:
                        connection = socket.socket(family, kind, protocol)
                        for option in self.socket_options or []:
                            connection.setsockopt(*option)
                        if self.source_address:
                            connection.bind(self.source_address)
                        connection.setblocking(False)
                        result = connection.connect_ex(address)
                        if result not in (0, errno.EISCONN) and result not in pending:
                            raise OSError(result, "Target connection failed")
                        while result in pending:
                            deadline.check()
                            if _wait(connection, True):
                                result = connection.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                                if result:
                                    raise OSError(result, "Target connection failed")
                        deadline.check()
                        connection.settimeout(self.timeout)
                        deadline.track(connection)
                        return connection
                    except OSError as failure:
                        error = failure
                        if connection is not None:
                            connection.close()
                    except BaseException:
                        if connection is not None:
                            connection.close()
                        raise
                deadline.check()
                raise NewConnectionError(self, "Failed to establish target connection") from error

        class TrackedHTTP(TrackedConnection, HTTPConnection):
            pass

        class TrackedHTTPS(TrackedConnection, HTTPSConnection):
            pass

        class HTTPPool(HTTPConnectionPool):
            ConnectionCls = TrackedHTTP

        class HTTPSPool(HTTPSConnectionPool):
            ConnectionCls = TrackedHTTPS

        self.pool_classes = {"http": HTTPPool, "https": HTTPSPool}
        super().__init__(max_retries=0)
        self.poolmanager.pool_classes_by_scheme = self.pool_classes

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host, pool = super().build_connection_pool_key_attributes(request, verify, cert)
        if host["scheme"] == "https":
            location = DEFAULT_CA_BUNDLE_PATH if verify is True else verify
            if location and cert is None and os.path.exists(location):
                found = os.stat(location)
                try:
                    pool["ssl_context"] = _verifying_context(location, (found.st_mtime_ns, found.st_size))
                except OSError as error:
                    raise requests.exceptions.SSLError(error, request=request) from error
            else:
                pool["ssl_context"] = _tls_context()
        return host, pool

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)  # checks the paths and sets cert_reqs
        if verify and cert is None:
            conn.ca_certs = conn.ca_cert_dir = None  # already in the context: urllib3 would read them again

    def proxy_manager_for(self, proxy, **kwargs):
        manager = super().proxy_manager_for(proxy, **kwargs)
        manager.pool_classes_by_scheme = self.pool_classes
        return manager


def _is_web_encoding(name):
    """Whether a Content-Type may choose this charset. UTF-16 counts here only: a page that declares it in its HTML is not UTF-16."""
    try:
        codec = codecs.lookup(name).name
    except (LookupError, ValueError):  # not a codec Python knows, or not a valid name
        return False
    return codec.startswith("utf-16") or WEB_CODECS.fullmatch(codec) is not None


def read_response(call, *args, max_bytes=1048576, timeout=10, should_stop=None, **kwargs):
    """Read a prefix, never import ambient auth, and close every owned resource.

    Requests API functions use a private session/adapter. An injected transport
    is a test seam; it must implement the same nonblocking/bounded contract.
    """
    with _RequestDeadline(timeout, should_stop) as deadline, requests.Session() as session:
        session.trust_env = False
        adapter = _DeadlineAdapter(deadline)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        if call is None or call is requests.request:
            send = session.request
        elif call is requests.get:
            send = session.get
        else:
            send = call
        kwargs["auth"] = AnonymousAuth()
        response = None
        body = bytearray()
        try:
            deadline.check()
            response = send(*args, stream=True, timeout=timeout, **kwargs)
            response.autopwn_truncated = False
            for chunk in response.iter_content(chunk_size=8192):
                deadline.check()
                if not chunk:
                    continue
                remaining = max_bytes - len(body)
                body.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    response.autopwn_truncated = True
                    break
            deadline.check()
        except (requests.RequestException, OSError):
            # Interrupted headers/body can surface as EOF, protocol or SSL errors.
            # Preserve cancellation vs ordinary failure for resumable scanners.
            deadline.check()
            raise
        finally:
            if response is not None:
                response.close()
        response._content, response._content_consumed = bytes(body), True
        # The target chooses the charset, and response.text decodes with it on every use. Some of Python's codecs raise an
        # error that is not a RequestException, or take quadratic time. Requests also reads an unknown charset as UTF-8.
        if isinstance(response.encoding, str) and not _is_web_encoding(response.encoding):
            response.encoding = "utf-8"
        return response
