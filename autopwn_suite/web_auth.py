# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Single administrator account, private password hashes and revocable sessions."""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

ACCOUNT_FILE = "web_ui_auth.json"
COOKIE = "autopwn_session"
LOGIN_COOKIE = "autopwn_login"
SESSION_SECONDS = 8 * 60 * 60
CHALLENGE_SECONDS = 5 * 60
LOGIN_ASSETS = frozenset({"/login", "/login.js", "/login.css"})
# The sign-in page uses no inline script or style, so it gets a strict policy.
LOGIN_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
             "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
# The dashboard still relies on inline event handlers and style attributes, so it must allow
# 'unsafe-inline' for now; everything else is limited to the same origin. Removing the inline
# handlers would let this become as strict as the sign-in policy.
DASHBOARD_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                 "img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; form-action 'self'; "
                 "base-uri 'none'; frame-ancestors 'none'")
PERMISSIONS_POLICY = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), microphone=(), payment=(), usb=(), interest-cohort=()"
_USERNAME = re.compile(r"[A-Za-z0-9_.@-]{1,64}")
_HASH = re.compile(r"scrypt\$32768\$8\$3\$[0-9a-f]{32}\$[0-9a-f]{128}")
_CSRF = re.compile(r"[A-Za-z0-9_-]{43}")
_CHALLENGE = re.compile(r"([0-9]{1,12})\.([A-Za-z0-9_-]{43})")
_HOST_NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*")


class AccountUnavailable(RuntimeError):
    pass


class InvalidCredentials(ValueError):
    pass


class InvalidAccount(ValueError):
    """The submitted username or password breaks the account rule that `code` names in ACCOUNT_RULES."""

    def __init__(self, code):
        super().__init__(ACCOUNT_RULES[code])
        self.code = code


# Responses use these fixed texts, never the text of a caught exception.
ACCOUNT_UNAVAILABLE = "Dashboard account is unavailable. Run --web-reset-account on the server."
CREDENTIALS_REJECTED = "Current password is incorrect or the account changed."
ACCOUNT_RULES = {
    "invalid_username": "Username must contain 1–64 letters, numbers, dots, underscores, @ or hyphens.",
    "invalid_password_length": "Password must contain 15–128 characters.",
    "invalid_password_unicode": "Password contains invalid Unicode.",
}


def allowed_hosts(setting):
    """Return the host names in a comma-separated AUTOPWN_WEB_ALLOWED_HOSTS value."""
    names = {name.strip().lower().rstrip(".") for name in setting.split(",") if name.strip()}
    for name in names:
        if not _HOST_NAME.fullmatch(name):
            raise ValueError(f"AUTOPWN_WEB_ALLOWED_HOSTS: {name!r} is not a host name. Use names without a scheme or port, separated by commas.")
    return frozenset(names)


def host_allowed(host, names):
    """Check a Host header. An IP address always passes: DNS rebinding needs a name that its owner can point here."""
    if host.startswith("["):
        name, _, port = host[1:].partition("]")
        port = port.removeprefix(":")
    else:
        name, _, port = host.partition(":")
    if port and not (port.isascii() and port.isdigit()):
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        name = name.lower().removesuffix(".")
        return name == "localhost" or name in names


def validate_account(username, password):
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise InvalidAccount("invalid_username")
    if not isinstance(password, str) or not 15 <= len(password) <= 128 or password.isspace():
        raise InvalidAccount("invalid_password_length")
    try:
        password.encode("utf-8")
    except UnicodeError:
        raise InvalidAccount("invalid_password_unicode") from None


def password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=32768, r=8, p=3,
                            maxmem=64 * 1024 * 1024, dklen=64)
    return f"scrypt$32768$8$3${salt.hex()}${digest.hex()}"


def password_matches(password, encoded):
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        return False
    salt, expected = encoded.split("$")[-2:]
    try:
        candidate = password.encode("utf-8")
    except UnicodeError:
        return False
    actual = hashlib.scrypt(candidate, salt=bytes.fromhex(salt), n=32768, r=8, p=3,
                            maxmem=64 * 1024 * 1024, dklen=64)
    return secrets.compare_digest(actual.hex(), expected)


class AccountStore:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self._revision = None

    @contextmanager
    def transaction(self):
        """Serialize changes with CLI resets, including separate processes."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(str(self.path) + ".lock", flags, 0o600)
            try:
                until = time.monotonic() + 5
                while True:
                    try:
                        if os.name == "nt":
                            import msvcrt
                            os.lseek(descriptor, 0, os.SEEK_SET)
                            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= until:
                            raise AccountUnavailable("Account file is busy; retry the operation.") from None
                        time.sleep(.05)
                yield
            finally:
                # Closing the descriptor releases the OS lock even after failure.
                os.close(descriptor)

    def load(self):
        try:
            with self.lock, self.path.open(encoding="utf-8") as source:
                raw = source.read(4097)
            if len(raw) > 4096:
                raise ValueError("Account configuration is too large")
            data = json.loads(raw)
            if (not isinstance(data, dict) or set(data) != {"username", "password_hash", "revision"}
                    or not isinstance(data["username"], str) or not _USERNAME.fullmatch(data["username"])
                    or not isinstance(data["password_hash"], str) or not _HASH.fullmatch(data["password_hash"])
                    or not isinstance(data["revision"], str) or not re.fullmatch(r"[0-9a-f]{32}", data["revision"])):
                raise ValueError("Invalid account configuration")
            return data
        except (OSError, ValueError, UnicodeError, RecursionError):
            raise AccountUnavailable(ACCOUNT_UNAVAILABLE) from None

    def revision(self):
        """The revision in the file, which is read again only when it was replaced or changed. A reset by another
        process replaces the file, so it still ends every session at the next check."""
        try:
            found = self.path.stat()
        except OSError:
            raise AccountUnavailable(ACCOUNT_UNAVAILABLE) from None
        # Taken before the read: if the file changes in between, the next check reads it again.
        stamp = (found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns)
        known = self._revision
        if known is None or known[0] != stamp:
            known = self._revision = (stamp, self.load()["revision"])
        return known[1]

    def _save(self, username, encoded):
        data = {"username": username, "password_hash": encoded, "revision": secrets.token_hex(16)}
        temporary = self.path.with_name(f".{self.path.name}.{secrets.token_hex(16)}.tmp")
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                json.dump(data, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            # On Windows, replacing a file that another process has open fails with PermissionError until
            # it is closed, and the running dashboard reads this one now and then, so retry briefly.
            for attempt in range(20):
                try:
                    os.replace(temporary, self.path)
                    break
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(.05)
        finally:
            temporary.unlink(missing_ok=True)
        return data

    def initialize(self):
        with self.transaction():
            if self.path.exists():
                self.load()  # Corruption never silently restores a default account.
                return None
            password = secrets.token_urlsafe(24)
            self._save("admin", password_hash(password))
            return "admin", password

    def reset(self):
        with self.transaction():
            password = secrets.token_urlsafe(24)
            self._save("admin", password_hash(password))
            return "admin", password

    def change(self, revision, current_password, username, new_password):
        with self.transaction():
            data = self.load()
            if data["revision"] != revision or not password_matches(current_password, data["password_hash"]):
                raise InvalidCredentials(CREDENTIALS_REJECTED)
            validate_account(username, new_password if new_password else "validation-placeholder")
            encoded = password_hash(new_password) if new_password else data["password_hash"]
            return self._save(username, encoded)


def show_credentials(credentials, path):
    if credentials:
        username, password = credentials
        print("\n  Dashboard account created. Save this password; it is shown only now.")
        print(f"  Username: {username}\n  Password: {password}\n  Account file: {path}\n")


@dataclass(frozen=True)
class LoginSession:
    revision: str
    csrf: str
    expires: float


class DashboardAuth:
    def __init__(self, store):
        self.store = store
        self.sessions = {}
        self.failures = {}
        self.lock = threading.RLock()
        self.hash_slots = threading.BoundedSemaphore(2)
        # Sign-in challenges are signed with this key and never stored, so no number of requests can fill or
        # evict them. A new process has a new key, which ends every challenge that is still open.
        self.challenge_key = secrets.token_bytes(32)

    def new_session(self, revision):
        token = secrets.token_urlsafe(32)
        entry = LoginSession(revision, secrets.token_urlsafe(32), time.monotonic() + SESSION_SECONDS)
        with self.lock:
            self.sessions = {key: value for key, value in self.sessions.items() if value.expires > time.monotonic()}
            if len(self.sessions) >= 128:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[hashlib.sha256(token.encode()).hexdigest()] = entry
        return token, entry

    def _challenge_mac(self, expires, csrf, revision):
        message = f"autopwn-login-challenge\n{expires}\n{csrf}\n{revision}".encode()
        return base64.urlsafe_b64encode(hmac.new(self.challenge_key, message, hashlib.sha256).digest()).rstrip(b"=").decode()

    def new_challenge(self, revision):
        """Return the cookie value and the CSRF token of a sign-in challenge; the server keeps nothing."""
        csrf = secrets.token_urlsafe(32)
        # Wall-clock time, not time.monotonic(), because the expiry is visible to the client and the monotonic
        # clock would disclose how long the host has been up. The clock only bounds a challenge, which carries no
        # authority: any client can fetch a new one.
        expires = int(time.time()) + CHALLENGE_SECONDS
        return f"{expires}.{self._challenge_mac(expires, csrf, revision)}", csrf

    def challenge_valid(self, cookie, csrf, revision):
        """True for a cookie this process issued for this CSRF token and account revision, within its lifetime."""
        if not isinstance(cookie, str) or not isinstance(csrf, str):
            return False
        parsed = _CHALLENGE.fullmatch(cookie)
        if not parsed or not _CSRF.fullmatch(csrf):
            return False
        expires, mac = parsed.groups()
        return hmac.compare_digest(mac, self._challenge_mac(expires, csrf, revision)) and int(expires) > time.time()

    def find(self, token):
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            entry = self.sessions.get(key)
        if not entry:
            return None
        if entry.expires <= time.monotonic() or entry.revision != self.store.revision():
            self.revoke(token)
            return None
        return entry

    def revoke(self, token):
        if isinstance(token, str):
            with self.lock:
                self.sessions.pop(hashlib.sha256(token.encode()).hexdigest(), None)

    def stream_valid(self, token):
        try:
            return self.find(token) is not None
        except AccountUnavailable:
            return False

    def rate_limited(self, address):
        with self.lock:
            now = time.monotonic()
            self.failures = {key: value for key, value in self.failures.items() if value[1] > now}
            return self.failures.get(address, (0, 0))[0] >= 5 or sum(value[0] for value in self.failures.values()) >= 30

    def failed(self, address):
        with self.lock:
            count, until = self.failures.get(address, (0, time.monotonic() + 60))
            self.failures[address] = count + 1, until


def install_auth(app, static_dir, account_path, bind_host=""):
    """Install before all other handlers so new routes are private by default."""
    from urllib.parse import urlsplit

    from flask import g, jsonify, redirect, request, send_from_directory
    from flask.json.provider import DefaultJSONProvider

    class BoundedJSONProvider(DefaultJSONProvider):
        def loads(self, s, **kwargs):
            # Python 3.10 and 3.11 raise RecursionError for about a thousand nested brackets, which is
            # not a ValueError, so a 2 KB request body would be a server error instead of malformed JSON.
            try:
                return super().loads(s, **kwargs)
            except RecursionError:
                raise ValueError("JSON is nested too deeply") from None

    app.json = BoundedJSONProvider(app)
    hosts = allowed_hosts(os.environ.get("AUTOPWN_WEB_ALLOWED_HOSTS", ""))
    store = AccountStore(account_path)
    show_credentials(store.initialize(), store.path)
    auth = DashboardAuth(store)
    app.extensions["dashboard_auth"] = auth
    secure_cookie = os.environ.get("AUTOPWN_WEB_SECURE_COOKIE") == "1"
    # A dashboard behind a proxy worked with any name before this setting existed, and an update must not
    # lock its operator out. The names are checked there as soon as they are listed.
    any_host = secure_cookie and not hosts
    if bind_host:
        hosts |= {bind_host.lower()}
    public = {"/login", "/login.js", "/login.css", "/favicon.ico", "/api/auth/login"}

    def set_cookie(response, token, *, login=False):
        response.set_cookie(LOGIN_COOKIE if login else COOKIE, token, max_age=CHALLENGE_SECONDS if login else SESSION_SECONDS,
                            httponly=True, secure=secure_cookie or request.is_secure, samesite="Strict", path="/")

    def csrf_valid(entry):
        token = request.headers.get("X-CSRF-Token", "")
        return bool(entry and _CSRF.fullmatch(token) and secrets.compare_digest(entry.csrf, token))

    @app.before_request
    def authenticate_request():
        if not any_host and not host_allowed(request.host, hosts):
            return jsonify({"error": "This host name is not allowed. Add it to AUTOPWN_WEB_ALLOWED_HOSTS on the server, or use localhost or the IP address.",
                            "code": "host_not_allowed"}), 403
        if request.path in ("/api/auth/login", "/api/auth/account"):
            request.max_content_length = 4096
        try:
            local = ipaddress.ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            local = False
        # A TLS-terminating proxy must be explicitly configured and its backend
        # restricted; untrusted forwarded headers never change this decision.
        if request.path not in public - {"/api/auth/login"} and not (local or request.is_secure or secure_cookie):
            return jsonify({"error": "HTTPS is required for remote dashboard access. Use HTTPS or connect through localhost.", "code": "https_required"}), 403
        origin = request.headers.get("Origin")
        expected = ("https" if secure_cookie else request.scheme, request.host.lower())
        if origin:
            try:
                parsed = urlsplit(origin)
                same = (parsed.scheme, parsed.netloc.lower()) == expected and not parsed.path and not parsed.query and not parsed.fragment
            except ValueError:
                same = False
            if not same:
                return jsonify({"error": "Cross-origin requests are not allowed.", "code": "cross_origin"}), 403
        if request.path in public:
            return None
        try:
            g.dashboard_session = auth.find(request.cookies.get(COOKIE))
        except AccountUnavailable:
            return jsonify({"error": ACCOUNT_UNAVAILABLE, "code": "account_unavailable"}), 503
        if g.dashboard_session is None:
            if request.path.startswith("/api/") or request.method not in ("GET", "HEAD"):
                return jsonify({"error": "Authentication required.", "code": "auth_required"}), 401
            return redirect("/login")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not csrf_valid(g.dashboard_session):
            return jsonify({
                "error": "Invalid or missing CSRF token. Refresh the page and retry.",
                "code": "csrf_invalid",
            }), 403

    @app.after_request
    def private_responses(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        # Only an authenticated dashboard page needs the looser policy; sign-in, redirects and errors get the strict one.
        signed_in = getattr(g, "dashboard_session", None) is not None
        response.headers["Content-Security-Policy"] = DASHBOARD_CSP if signed_in and request.path not in LOGIN_ASSETS else LOGIN_CSP
        response.headers["Permissions-Policy"] = PERMISSIONS_POLICY
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response

    @app.get("/login")
    def dashboard_login_page():
        return send_from_directory(str(static_dir), "login.html")

    @app.route("/api/auth/login", methods=["GET", "POST"])
    def dashboard_login():
        try:
            data = store.load()
            if request.method == "GET":
                cookie, csrf = auth.new_challenge(data["revision"])
                response = jsonify({"csrf_token": csrf})
                set_cookie(response, cookie, login=True)
                return response
            if not auth.challenge_valid(request.cookies.get(LOGIN_COOKIE), request.headers.get("X-CSRF-Token", ""), data["revision"]):
                return jsonify({"error": "Sign-in expired. Refresh the page and retry.", "code": "login_expired"}), 403
            if not request.is_json:
                return jsonify({"error": "Sign-in requires JSON.", "code": "login_json_required"}), 400
            body = request.get_json(silent=True)
            if not isinstance(body, dict) or set(body) != {"username", "password"}:
                return jsonify({"error": "Enter your username and password.", "code": "login_fields_required"}), 400
            address = request.remote_addr or "unknown"
            if auth.rate_limited(address) or not auth.hash_slots.acquire(blocking=False):
                return jsonify({"error": "Too many sign-in attempts. Try again in a minute.", "code": "too_many_attempts"}), 429, {"Retry-After": "60"}
            try:
                password_ok = password_matches(body["password"], data["password_hash"])
                # surrogatepass: a lone surrogate in the JSON must be a failed sign-in, not an encoding error.
                username_ok = isinstance(body["username"], str) and secrets.compare_digest(
                    body["username"].encode("utf-8", "surrogatepass"), data["username"].encode())
            finally:
                auth.hash_slots.release()
            if not username_ok or not password_ok:
                auth.failed(address)
                return jsonify({"error": "Incorrect username or password.", "code": "login_incorrect"}), 401
            auth.revoke(request.cookies.get(COOKIE))
            token, entry = auth.new_session(data["revision"])
            response = jsonify({"username": data["username"], "csrf_token": entry.csrf})
            set_cookie(response, token)
            response.delete_cookie(LOGIN_COOKIE, path="/")
            return response
        except AccountUnavailable:
            return jsonify({"error": ACCOUNT_UNAVAILABLE, "code": "account_unavailable"}), 503

    @app.get("/api/auth/session")
    def dashboard_session():
        try:
            return jsonify({"username": store.load()["username"], "csrf_token": g.dashboard_session.csrf})
        except AccountUnavailable:
            return jsonify({"error": ACCOUNT_UNAVAILABLE, "code": "account_unavailable"}), 503

    @app.post("/api/auth/logout")
    def dashboard_logout():
        auth.revoke(request.cookies.get(COOKIE))
        response = jsonify({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.put("/api/auth/account")
    def dashboard_account():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) != {"username", "current_password", "new_password"}:
            return jsonify({"error": "Enter your username, current password and optional new password.", "code": "account_fields_required"}), 400
        if not isinstance(body["new_password"], str):
            return jsonify({"error": "New password must be text.", "code": "new_password_type"}), 400
        address = request.remote_addr or "unknown"
        if auth.rate_limited(address) or not auth.hash_slots.acquire(blocking=False):
            return jsonify({"error": "Too many attempts. Try again in a minute.", "code": "too_many_attempts"}), 429
        try:
            data = store.change(g.dashboard_session.revision, body["current_password"], body["username"], body["new_password"])
            token, entry = auth.new_session(data["revision"])
            auth.revoke(request.cookies.get(COOKIE))
            response = jsonify({"username": data["username"], "csrf_token": entry.csrf})
            set_cookie(response, token)
            return response
        except InvalidCredentials:
            auth.failed(address)
            return jsonify({"error": CREDENTIALS_REJECTED, "code": "current_password_incorrect"}), 403
        except InvalidAccount as error:
            return jsonify({"error": ACCOUNT_RULES[error.code], "code": error.code}), 400
        except ValueError:
            return jsonify({"error": "The account details could not be used.", "code": "account_details_invalid"}), 400
        except (AccountUnavailable, OSError):
            return jsonify({"error": "Account could not be saved. The previous account is unchanged.", "code": "account_save_failed"}), 503
        finally:
            auth.hash_slots.release()

    return auth
