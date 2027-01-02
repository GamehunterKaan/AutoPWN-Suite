# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""
AutoPWN Suite - Embedded Web UI
================================
Usage:
    autopwn-suite --web [--web-host 127.0.0.1] [--web-port 8080]

Features:
  - Multiple concurrent scans (browser-launched)
  - Scan profiles (saved configurations)
  - Scheduled scans (cron-style)
  - Email + webhook notifications on scan completion
  - Persistent settings (stored in web_ui_settings.json)

API:
  GET  /                        -> dashboard

  Scans:
  GET  /api/scans               -> list all scan jobs
  GET  /api/scans/<id>/hosts    -> the hosts as that scan saw them
  POST /api/scan/start          -> start a new scan
  POST /api/scan/stop           -> stop a scan {"scan_id": "..."}

  Hosts / log / events:
  GET  /api/hosts               -> all hosts (merged)
  GET  /api/log                 -> log history
  GET  /api/events              -> SSE stream

  Settings:
  GET  /api/settings            -> all settings
  PUT  /api/settings            -> save settings (full replace)

  Profiles:
  GET  /api/profiles            -> list scan profiles
  POST /api/profiles            -> create profile
  PUT  /api/profiles/<id>       -> update profile
  DELETE /api/profiles/<id>     -> delete profile

  Schedules:
  GET  /api/schedules           -> list scheduled scans
  POST /api/schedules           -> create schedule
  PUT  /api/schedules/<id>      -> update schedule
  DELETE /api/schedules/<id>    -> delete schedule
"""

from __future__ import annotations

import errno
import gettext
import hmac
import html as _html
import io
import ipaddress
import json
import logging
import math
import os
import queue
import shutil
import smtplib
import ssl
import stat
import string
import threading
import time
import unicodedata
import uuid
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from functools import partial, wraps
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from autopwn_suite import i18n, update_checker
from autopwn_suite.credential_files import (
    NIST_API_KEY,
    SMTP_PASSWORD,
    WEBHOOK_SECRET,
    WEBHOOK_URL,
    CredentialFileError,
    credential_from_environment,
    delivery_error_summary,
)
from autopwn_suite.i18n import N_
from autopwn_suite.nist_search import VulnerabilityLookup
from autopwn_suite.nmap_progress import ScanCancelled
from autopwn_suite.paths import data_dir
from autopwn_suite.text import printable
from autopwn_suite.vulnerability_db import DatabaseInUse, DatabaseUnavailable, database_path, database_status, update_database
from autopwn_suite.web.options import CHECKS as WEB_CHECKS
from autopwn_suite.web.options import normalize_options
from autopwn_suite.web.runtime import redact_target, redact_text
from autopwn_suite.web_auth import ACCOUNT_FILE, COOKIE, AccountStore, allowed_hosts, install_auth, show_credentials

try:
    import requests as _requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from flask import Flask, Response, jsonify, request, send_from_directory
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False


# ── Input validation ──────────────────────────────────────────────────────────

import re as _re

# Characters allowed in nmap targets: IPs, CIDR, hostnames, ranges
_TARGET_RE = _re.compile(r'^[a-zA-Z0-9\.\-\:\/\, ]+$')
# Shell metacharacters that must never appear in nmap arguments
_SHELL_DANGEROUS = set(';|&`$(){}[]<>!\n\r\\\'\"~')

# What a hostname of a website-only target can have: these, and beyond ASCII letters, marks, digits and the signs that
# international names allow between letters.
_HOSTNAME_ASCII = frozenset(string.ascii_letters + string.digits + "-_")
_HOSTNAME_JOINERS = frozenset("\u00b7\u30fb\u200c\u200d")

# The dashboard has no free-text Nmap options: it builds the arguments itself from the structured scan settings.
_NMAP_OPTIONS_REFUSED = "Nmap options are not accepted; use the scan technique, ports and detection settings"
_TIME_ZONE_UNKNOWN = "The time zone must be an IANA name that this machine knows, like Europe/Istanbul"
# The scan techniques the Scan Technique list of the scan and profile forms offers; "" leaves the default.
_SCAN_TECHNIQUES = ("", "-sS", "-sT", "-sA", "-sW", "-sM", "-sU", "-sN", "-sF", "-sX")
# A port specification: port numbers (1-65535), ranges and comma lists. Nothing in it is whitespace or starts an option.
_PORT_SPEC_RE = _re.compile(r"[1-9][0-9]{0,4}(?:-[1-9][0-9]{0,4})?(?:,[1-9][0-9]{0,4}(?:-[1-9][0-9]{0,4})?)*")
_PORT_SPEC_MAX = 2048


class _OptionsRefused(ValueError):
    """Free-text Nmap options in a request, or in a profile or schedule that an earlier release stored."""


def _validate_target(target: str) -> Optional[str]:
    """Return an error string if the target is invalid, else None."""
    if not isinstance(target, str):
        return "target must be a string"
    if not target.strip():
        return "'target' is required"
    if any(c in _SHELL_DANGEROUS for c in target):
        return "target contains invalid characters"
    if not _TARGET_RE.match(target):
        return "target contains invalid characters"
    if any(token.startswith("-") for token in _re.split(r"[\s,]+", target)):
        return "target contains invalid characters"  # a target that starts with a dash is an Nmap option
    return None


def _refuse_options(value) -> None:
    """Nmap options are not accepted as text: only an empty (or blank) string is the default."""
    if not isinstance(value, str):
        raise ValueError("'nmap_flags' must be a string")
    if value.strip():
        raise _OptionsRefused(_NMAP_OPTIONS_REFUSED)


def _checked_ports(ports: str) -> str:
    """The port specification without surrounding blanks, or ValueError unless it is numbers, ranges and lists."""
    ports = ports.strip()
    if not ports:
        return ""
    if (len(ports) > _PORT_SPEC_MAX or not _PORT_SPEC_RE.fullmatch(ports)
            or any(int(number) > 65535 for number in _re.findall(r"[0-9]+", ports))
            or any(int(first) > int(last) for first, last in _re.findall(r"([0-9]+)-([0-9]+)", ports))):
        raise ValueError("'ports' must be port numbers and ranges such as 22,80,1-1000")
    return ports


def _is_web_hostname(name: str) -> bool:
    """Whether a name consists of what a hostname or IP address can have. Underscores and the letters, marks and digits
    of every script are in use; other signs, and a dash at the start, are typing errors."""
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    labels = name.removesuffix(".").split(".")
    return not name.startswith("-") and all(labels) and all(
        character in _HOSTNAME_ASCII if character.isascii()
        else character in _HOSTNAME_JOINERS or unicodedata.category(character)[0] in "LMN"
        for label in labels for character in label)


def _validate_job_target(target, config):
    if config.get("scan_web") and not config.get("scan_ports", True):
        from autopwn_suite.web.webvuln import target_urls
        if not isinstance(target, str) or not target.strip() or len(target) > 8192:
            return "A web target is required (hostname or HTTP(S) URL)"
        if any(character in target for character in "\r\n\t ") or ("://" not in target and any(character in target for character in "/,")):
            return "Web-only scans require one hostname or HTTP(S) URL"
        try:
            hostname = urlsplit(target_urls(target)[0]).hostname
        except ValueError:
            return "Invalid HTTP(S) target"
        if not _is_web_hostname(hostname):
            return "Invalid HTTP(S) target"
        return None
    if isinstance(target, str) and "://" in target:
        return "Use Web only for an HTTP(S) URL"
    return _validate_target(target)


# ── Paths ─────────────────────────────────────────────────────────────────────

_MODULE_DIR  = Path(__file__).parent
_STATIC_DIR  = _MODULE_DIR / "web_ui_static"
_DATA_DIR    = data_dir()
try:
    _DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
except OSError:
    # Importing the CLI must not need a writable data directory (--version, --help); the dashboard fails when it
    # first writes there.
    pass
_SETTINGS_FILE = _DATA_DIR / "web_ui_settings.json"
_OFFLINE_ONLY = False
_mode_lock = threading.RLock()
_notification_operations = 0
_VULNERABILITY_DB = None
_database_update_lock = threading.Lock()
_database_update = {"running": False, "message": "", "current": 0, "total": 0, "error": None, "error_code": None}


def _database_progress(message, current, total):
    with _database_update_lock:
        _database_update.update(message=message, current=current, total=total)


def _start_database_update():
    """Start a database update in the background; the error code that refused it, or None."""
    with _mode_lock:
        if _offline_enabled():
            return "db_update_offline"
        with _database_update_lock:
            if _database_update["running"]:
                return "db_update_already_running"
            _database_update.update(running=True, message="Starting download", current=0, total=0, error=None, error_code=None)
        try:
            threading.Thread(target=_update_vulnerability_database, args=(i18n.current(),), daemon=True).start()
        except Exception as exc:
            with _database_update_lock:
                _database_update["running"] = False
            logging.error("Could not start vulnerability database update (%s)", type(exc).__name__)
            return "db_update_start_failed"
    return None


_DATABASE_REFRESH_RETRY = timedelta(hours=1)
_database_refresh_tried = None  # When the dashboard last started an automatic update


def _refresh_database_if_due():
    """Update a local database that REFRESH_AFTER made due, at most once an hour, while automatic updates are on,
    the dashboard is online and no scan runs (on Windows a running scan's reader blocks the replace). A missing
    database is only recommended in Settings: its first download is the operator's choice."""
    global _database_refresh_tried
    if _get_setting("vulnerability_db_auto_update") is False or _offline_enabled():
        return
    now = datetime.now(timezone.utc)
    if _database_refresh_tried is not None and now - _database_refresh_tried < _DATABASE_REFRESH_RETRY:
        return
    if any(job.status in ("running", "stopping") for job in _all_scans()):
        return
    if not database_status(_VULNERABILITY_DB)["refresh_due"]:
        return
    _database_refresh_tried = now
    if _start_database_update() is None:
        logging.info("Refreshing the local vulnerability database automatically")


_DATABASE_UPDATE_ERRORS = {
    "db_in_use": "A running scan is using the database, or the file is read-only. Stop running scans, make it writable and update again; "
                 "the previous database is preserved.",
    "db_download_failed": "Download failed. Check your connection and available disk space; the previous database is preserved.",
}


def _update_vulnerability_database(language=None):
    i18n.use(language)
    try:
        update_database(_VULNERABILITY_DB, _database_progress)
    except Exception as error:
        logging.error("Vulnerability database update failed (%s); retaining the previous database", type(error).__name__)
        code = "db_in_use" if isinstance(error, DatabaseInUse) else "db_download_failed"
        with _database_update_lock:
            _database_update.update(error=_DATABASE_UPDATE_ERRORS[code], error_code=code, message="Update failed")
    finally:
        with _database_update_lock:
            _database_update["running"] = False


# ── Self-update (checks GitHub, then fast-forwards a git checkout or runs pipx, uv or pip; explicit or periodic, never offline) ──

_UPDATE_BRANCH = "main"
_app_update_lock = threading.Lock()
_app_update = {"running": None, "checked_at": None, "status": None, "error": None, "error_code": None,
               "result": None}
_start_commit = None  # the checkout's commit when the server started; None when it does not run from a checkout
_start_version = None  # the installed package's version when the server started; None when none is installed
_update_hold_logged = None  # the hold code the scheduler last logged
# Fixed text for each UpdateCheckError code: the error's own message is never sent.
_APP_UPDATE_ERRORS = {
    "update_unreachable": "Could not reach GitHub. Check the connection and try again.",
    "update_not_found": "GitHub has no release or branch to compare against.",
    "update_rate_limited": "GitHub API rate limit exceeded; try again later.",
    "update_http_error": "GitHub returned an error; try again later.",
    "update_bad_response": "GitHub returned an unexpected response.",
    "update_invalid_repo": "AUTOPWN_UPDATE_REPO must be written OWNER/REPO.",
    "update_invalid_ref": "The latest release tag is not a plain git name.",
    "update_not_checkout": "This copy is not a git checkout, so it cannot update itself. Update it the way it was installed.",
    "update_git_failed": "git could not complete the update. Check that git is installed and works in this checkout.",
    "update_dirty_worktree": "The checkout has uncommitted or untracked changes; commit or stash them before updating.",
    "update_fetch_failed": "git fetch from GitHub failed. Check the connection and try again.",
    "update_diverged": "The checkout has diverged from the update, so it cannot be fast-forwarded. Resolve it with git.",
    "update_detached_head": "HEAD is detached; check out a branch before updating from the commit channel.",
    "update_binary": "A standalone binary cannot replace itself; download the new one from the releases page and verify it.",
    "update_docker": "A container cannot update its own image; on the host, run docker compose pull and docker compose up -d.",
    "update_tool_missing": "pipx or uv, which installed this copy, is not on the PATH of the dashboard's account.",
    "update_needs_root": "This installation belongs to another account; update it with sudo autopwn-suite --apply-update.",
    "update_needs_cli": "The dashboard does not install packages as root; update it with sudo autopwn-suite --apply-update.",
    "update_install_failed": "The package manager could not install the update. Update it from the command line.",
    "update_manifest_missing": "The release has no signed manifest, so the update cannot be tied to an attested build.",
    "update_manifest_unverified": "The release manifest did not verify against the project's release workflow.",
    "update_extra_missing": "Checking the release signature needs the update extra; install it with pip install -r requirements.txt or poetry install --extras update.",
    "update_trust_root_unavailable": "Could not load the Sigstore trust root, so the release could not be checked. Try again later.",
    "update_manifest_mismatch": "The release tag no longer matches the commit the signed manifest records.",
    "update_repo_not_pypi": "AUTOPWN_UPDATE_REPO names another repository, and PyPI holds only the upstream releases.",
    "update_windows": "Windows locks the files of a running program; stop the dashboard, then update it from a terminal.",
}


def _app_update_error(error, generic):
    """The stable code and fixed text for a refused or failed check or update."""
    if error.code in _APP_UPDATE_ERRORS:
        return error.code, _APP_UPDATE_ERRORS[error.code]
    return "update_failed", generic


def _restart_required(commit=None):
    """Whether the checkout moved, or the installed package changed version, since the server started (an update
    from here, the CLI, git or a package manager), so the code on disk is no longer the code this process runs."""
    if _start_commit is not None:
        commit = commit or update_checker.current_commit()
        return commit is not None and commit != _start_commit
    if _start_version is not None:
        version = update_checker.installed_version()
        return version is not None and version != _start_version
    return False


def _as_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _dashboard_can_apply(method):
    """Whether Apply update can update this copy: as the CLI can, except that the dashboard, which the network reaches,
    never runs a package manager as root."""
    return update_checker.can_apply(method) and not (method in update_checker.PACKAGE_MANAGERS and _as_root())


class _UpdateHeld(Exception):
    """A new scan refused because an update is being applied or waits for the restart; args are (code, text)."""


def _update_hold():
    """The code and fixed text that make new scans and verifications wait for an update, or None."""
    with _app_update_lock:
        applying = _app_update["running"] == "apply"
    if applying:
        return "update_in_progress", N_("Wait for the update to finish before starting scans or verifications.")
    if _restart_required():
        # A run would mix the loaded code with the files the update changed on disk.
        return "update_restart_required", N_("Restart the dashboard to finish the update first.")
    return None


_AUTO_CHECK_INTERVAL = timedelta(hours=6)


def _auto_check_due():
    """Whether the page may ask GitHub on its own now: automatic checks are on and the last check is 6 hours old by
    the server's clock, so a browser whose clock is ahead cannot make it check every time it polls."""
    if _get_setting("update_auto_check") is False:
        return False
    with _app_update_lock:
        return _last_check_old()


def _last_check_old():
    """Whether the last check is 6 hours old; the caller holds _app_update_lock."""
    checked_at = _app_update["checked_at"]
    return checked_at is None or datetime.now(timezone.utc) - datetime.fromisoformat(checked_at) >= _AUTO_CHECK_INTERVAL


def _app_update_snapshot():
    with _app_update_lock:
        state = deepcopy(_app_update)
    commit = update_checker.current_commit()
    method = update_checker.install_method()
    command = update_checker.update_command(method)
    if method in update_checker.PACKAGE_MANAGERS and _as_root():
        command = "sudo autopwn-suite --apply-update"
    return {**state, "channel": update_checker.resolve_update_channel(None), "repo": update_checker.DEFAULT_REPO,
            "version": __version__, "checkout": commit is not None, "restart_required": _restart_required(commit),
            "install_method": method, "can_apply": _dashboard_can_apply(method), "update_command": command,
            "auto_check": _get_setting("update_auto_check") is not False, "check_due": _auto_check_due(),
            "offline_only": _offline_enabled(), "offline_locked": _OFFLINE_ONLY}


def _requested_update(automatic_allowed=False):
    """The channel a check or apply request names (None keeps the saved one) and whether the page asked on its own,
    or raise ValueError."""
    body = request.get_json(force=True, silent=True) or {}
    if not isinstance(body, dict):
        raise ValueError("Update request must be an object")
    channel = body.get("channel")
    if channel is not None and channel not in ("release", "commit"):
        raise ValueError("channel must be 'release' or 'commit'")
    automatic = body.get("automatic", False)
    if not isinstance(automatic, bool) or (automatic and not automatic_allowed):
        raise ValueError("automatic must be a boolean, and only a check can be automatic")
    return channel, automatic


def _claim_app_update(kind, automatic=False):
    """Mark a check or apply as running, or return the refusal when it may not start now. An automatic check is
    tested again here, in the same critical section as the claim, so a check that finished meanwhile counts."""
    with _mode_lock:
        if _offline_enabled():
            return jsonify({"error": "This server is in offline mode, so it does not contact GitHub.", "code": "update_offline"}), 409
        if kind == "apply":
            # A running job keeps using the code it loaded; the checkout must not change underneath it.
            if any(job.status in ("running", "stopping") for job in _all_scans()):
                return jsonify({"error": "Stop or finish active scans before applying an update.", "code": "update_blocked_scans"}), 409
            if _web_verifications_running:
                return jsonify({"error": "Wait for active web verifications to finish before applying an update.", "code": "update_blocked_verifications"}), 409
            with _database_update_lock:
                if _database_update["running"]:
                    return jsonify({"error": "Wait for the database update to finish before applying an update.", "code": "update_blocked_db_update"}), 409
        with _app_update_lock:
            if _app_update["running"]:
                return jsonify({"error": "An update check or update is already running.", "code": "update_already_running"}), 409
            if automatic and not _last_check_old():
                return jsonify({"error": "The last update check is less than 6 hours old.", "code": "update_not_due"}), 409
            _app_update["running"] = kind
    return None


# ── Settings persistence ──────────────────────────────────────────────────────

_DEFAULT_SETTINGS = {
    "nist_api_key": "",
    "offline_mode": False,
    "update_auto_check": True,
    "vulnerability_db_auto_update": True,
    "language": "",
    "email": {
        "enabled":  False,
        "smtp_host": "",
        "smtp_port": 587,
        "username":  "",
        "password":  "",
        "from_addr": "",
        "to_addr":   "",
        "on_complete": True,
        "on_error":    True,
        "on_vuln_found": True,
    },
    "webhook": {
        "enabled":       False,
        "url":           "",
        "format":        "json",
        "secret":        "",
        "on_complete":   True,
        "on_error":      True,
        "on_vuln_found": True,
    },
}

# The fields of each notification section and their types. Settings hold only these, the top-level keys of
# _DEFAULT_SETTINGS, so neither a save nor a hand-edited file can store a key or a type the dashboard does not use.
_NOTIFICATION_FIELDS = {
    "email": {"enabled": bool, "smtp_host": str, "smtp_port": int, "username": str, "password": str,
              "from_addr": str, "to_addr": str, "on_complete": bool, "on_error": bool, "on_vuln_found": bool},
    "webhook": {"enabled": bool, "url": str, "format": ("json", "slack", "teams"), "secret": str,
                "on_complete": bool, "on_error": bool, "on_vuln_found": bool},
}
_SETTINGS_ERRORS = {
    "unknown_setting": "Settings can only contain the keys the dashboard uses.",
    "invalid_setting_type": "A setting has a value of the wrong type.",
    "invalid_notification_config_type": "email and webhook must be objects",
    "invalid_language": "language must be empty or a supported language",
    "invalid_offline_mode_type": "offline_mode must be a boolean",
    "invalid_update_auto_check_type": "update_auto_check must be a boolean",
    "invalid_vulnerability_db_auto_update_type": "vulnerability_db_auto_update must be a boolean",
}


def _notification_field(kind, value):
    """`value` as a notification field of type `kind`, or one of the texts in the tuple `kind`; ValueError when it is not."""
    if type(kind) is tuple:
        if type(value) is not str or value not in kind:
            raise ValueError("Not a choice")
        return value
    # bool is an int subclass, and integer text is not a number: the stored type is exactly the default's.
    if type(value) is not kind or (kind is int and not 1 <= value <= 65535):
        raise ValueError("Wrong type")
    return value


def _checked_settings(data: dict):
    """The valid part of a settings object, and the error code of each value it leaves out (an unknown key or a
    wrong type), in the object's order. A save with any is refused; a stored file loads without them, and each
    known value left out takes its default."""
    checked, problems = {}, []
    for key, value in data.items():
        if key in _NOTIFICATION_FIELDS:
            if not isinstance(value, dict):
                problems.append("invalid_notification_config_type")
                continue
            section = checked[key] = {}
            for field, item in value.items():
                if field not in _NOTIFICATION_FIELDS[key]:
                    problems.append("unknown_setting")
                    continue
                try:
                    section[field] = _notification_field(_NOTIFICATION_FIELDS[key][field], item)
                except ValueError:
                    problems.append("invalid_setting_type")
        elif key in ("offline_mode", "update_auto_check", "vulnerability_db_auto_update"):
            if isinstance(value, bool):
                checked[key] = value
            else:
                problems.append(f"invalid_{key}_type")
        elif key == "language":
            if isinstance(value, str) and value in ("", *i18n.SUPPORTED_LANGUAGES):
                checked[key] = value
            else:
                problems.append("invalid_language")
        elif key == "nist_api_key":
            if isinstance(value, str):
                checked[key] = value
            else:
                problems.append("invalid_setting_type")
        else:
            problems.append("unknown_setting")
    return checked, problems


_settings: dict = {}
_settings_lock  = threading.Lock()


def _load_settings() -> None:
    global _settings
    if _SETTINGS_FILE.exists():
        try:
            data = json.loads(_SETTINGS_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Settings must be an object")
            # A wrong-typed offline_mode or update_auto_check, or an email or webhook that is not an object, may have
            # meant offline: the file is not loaded and the dashboard starts offline (AUTOPWN-SA-2026-022).
            expected = {"offline_mode": bool, "update_auto_check": bool, "email": dict, "webhook": dict}
            if any(key in data and not isinstance(data[key], kind) for key, kind in expected.items()):
                raise ValueError("Wrong type")
            checked, problems = _checked_settings(data)
            # An unknown key (one an earlier release stored, or a hand edit) is dropped, and a wrong-typed nist_api_key,
            # language or email or webhook field takes its default (notifications default to off): refusing the file
            # would start the dashboard offline over a leftover key after an upgrade. A copy keeps what was dropped.
            if problems:
                logging.error("Skipped %d unknown or invalid settings of %s; they take their default values. %s",
                              len(problems), _SETTINGS_FILE.name, _set_aside(_SETTINGS_FILE, move=False))
            # Deep merge with defaults so new keys are always present
            merged = _deep_merge(_DEFAULT_SETTINGS, checked)
            with _settings_lock:
                _settings = merged
            return
        except (OSError, ValueError, TypeError, RecursionError):
            # Fail closed: the unreadable file may have had offline mode on. Fixed text, no exception message.
            logging.error("Could not load %s; starting with offline mode on until the settings are saved. %s",
                          _SETTINGS_FILE.name, _set_aside(_SETTINGS_FILE, move=False))
            with _settings_lock:
                _settings = _deep_merge(_DEFAULT_SETTINGS, {"offline_mode": True})
            return
    with _settings_lock:
        _settings = _deep_merge(_DEFAULT_SETTINGS, {})
    if not _SETTINGS_FILE.exists():
        _save_settings()


def _replace_file(source: Path, target: Path) -> None:
    """Move a finished file into place. On Windows a virus scanner, an indexer or an editor can hold either file for
    a moment, so its access denied (5) and sharing violation (32) are retried for half a second."""
    for wait in (0.05, 0.1, 0.15, 0.2, None):
        try:
            os.replace(source, target)
            return
        except PermissionError as error:
            if wait is None or getattr(error, "winerror", None) not in (5, 32):
                raise
            time.sleep(wait)


def _write_json(path: Path, data: dict) -> None:
    """Replace a complete JSON document; an interrupted save keeps the old one."""
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        # Owner-only like the account file: these files hold the SMTP password, NVD key, webhook URL and signing secret,
        # and an existing data directory keeps whatever mode it already had.
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(data, output, indent=2)
            output.flush()
            os.fsync(output.fileno())
        _replace_file(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _owner_only(path: Path, discard_after: Optional[float] = None) -> bool:
    """Restrict an existing regular file that group or others can access to its owner (mode 0600), or delete it
    when `discard_after` seconds have passed since it was written. True when that ended an exposure to group or
    others. The file is opened without following symlinks, so the mode never changes on what a link points to."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return False
    except OSError as error:
        if error.errno == errno.ELOOP:
            return False  # a symlink: its target is not ours to change
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            return False
        exposed = bool(info.st_mode & 0o077)
        if discard_after is not None and time.time() - info.st_mtime > discard_after:
            os.unlink(path)
            return exposed
        if not exposed:
            return False
        os.fchmod(descriptor, 0o600)
        return True
    finally:
        os.close(descriptor)


# A temporary file younger than this may belong to a save that is still running in another process.
_STALE_TEMPORARY_SECONDS = 60


def _tighten_data_files() -> None:
    """Make the dashboard files that can hold credentials or scan targets owner-only. Releases before 2.7.0 wrote
    them with the process umask (usually mode 0644), and a file keeps its mode until it is saved again, which for
    the settings is only when settings change. This also deals with the temporary file of a save that an earlier
    release left behind. It never stops the dashboard from starting. POSIX only: Windows has no POSIX modes."""
    if os.name == "nt":
        return
    changed = failed = False
    try:
        leftovers = [(leftover, _STALE_TEMPORARY_SECONDS) for leftover in _DATA_DIR.glob(".web_ui_*.json.*.tmp")]
    except OSError:
        leftovers, failed = [], True
    files = [(file, None) for file in (_SETTINGS_FILE, _PROFILES_FILE, _SCHEDULES_FILE, _DATA_DIR / ACCOUNT_FILE)]
    for file, discard_after in files + leftovers:
        try:
            changed |= _owner_only(file, discard_after)
        except OSError:
            failed = True
    # Fixed text: neither a path nor the reason (it can name a file or an account) goes to the log.
    if changed:
        logging.warning("Restricted dashboard data files that other local users could read to their owner (mode 0600). "
                        "Rotate credentials that were saved while other accounts could read them.")
    if failed:
        logging.warning("Could not restrict every dashboard data file to its owner (mode 0600). "
                        "Check who owns and can read the files in the data directory.")


def _save_settings() -> None:
    with _settings_lock:
        _write_json(_SETTINGS_FILE, _settings)


def _deep_merge(base: dict, override: dict) -> dict:
    result = deepcopy(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = deepcopy(v)
    return result


# Credentials supplied through *_FILE variables override, and are never copied into,
# the persisted settings, so they stay in their own owner-only files.
_FILE_CREDENTIALS = {("nist_api_key",): NIST_API_KEY, ("email", "password"): SMTP_PASSWORD,
                     ("webhook", "url"): WEBHOOK_URL, ("webhook", "secret"): WEBHOOK_SECRET}


def _file_credential(path):
    try:
        return credential_from_environment(_FILE_CREDENTIALS[path])
    except CredentialFileError as error:
        logging.getLogger(__name__).error("%s", error)
        return None


def _get_setting(*keys):
    with _settings_lock:
        d = _settings
    for k in keys:
        d = d.get(k, {}) if isinstance(d, dict) else None
        if d is None:
            return None
    if keys in _FILE_CREDENTIALS:
        secret = _file_credential(keys)
        return d if secret is None else secret
    section = [path for path in _FILE_CREDENTIALS if path[:-1] == keys]
    if section and isinstance(d, dict):
        d = dict(d)
        for path in section:
            secret = _file_credential(path)
            if secret is not None:
                d[path[-1]] = secret
    return d


def _offline_enabled():
    """The CLI restriction takes precedence over the persisted dashboard toggle."""
    return _OFFLINE_ONLY or _get_setting("offline_mode") is True


def _notifications_offline(job):
    """Offline mode as the operator chose it (CLI restriction, toggle, or the job's own source).

    An automatic fallback to the local database (vulnerability_source_used) is not offline mode.
    """
    return _offline_enabled() or job.config.get("vulnerability_source") == "offline"


@contextmanager
def _notification_operation(job=None):
    """Reserve outbound notification work against an offline-mode transition."""
    global _notification_operations
    with _mode_lock:
        allowed = not (_notifications_offline(job) if job is not None else _offline_enabled())
        if allowed:
            _notification_operations += 1
    try:
        yield allowed
    finally:
        if allowed:
            with _mode_lock:
                _notification_operations -= 1


def _online_notification_route(handler):
    @wraps(handler)
    def guarded(*args, **kwargs):
        with _notification_operation() as allowed:
            if not allowed:
                return jsonify({"error": "Notifications are disabled in offline mode.", "code": "notifications_offline"}), 409
            return handler(*args, **kwargs)
    return guarded


# ── Profiles persistence ──────────────────────────────────────────────────────

_PROFILES_FILE = _DATA_DIR / "web_ui_profiles.json"
_profiles: dict = {}   # id -> profile dict
_profiles_lock  = threading.Lock()


def _set_aside(path: Path, *, move: bool) -> str:
    """Keep what the dashboard could not load (the next save rewrites the file) and log where it went."""
    kept = path.with_name(f"{path.name}.corrupt-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    try:
        if move:
            os.replace(path, kept)
        else:
            current = path.read_bytes()
            for earlier in path.parent.glob(path.name + ".corrupt-*"):
                try:
                    if earlier.read_bytes() == current:  # a start after a crash must not pile up copies
                        return f"The original of {path.name} is already kept as {earlier.name}."
                except OSError:
                    continue
            # Owner-only from creation like the original, which can hold scan targets.
            descriptor = os.open(kept, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "wb") as copy:
                copy.write(current)
    except OSError:
        return f"Could not keep a copy of {path.name}; the next save replaces it."
    return f"The original of {path.name} is kept as {kept.name}."


def _refused_profiles(profiles: dict) -> list:
    """Ids of the stored profiles that this release's validation refuses: those saved with Nmap options, which the
    dashboard no longer accepts, or with a technique or ports outside the structured fields."""
    refused = []
    for pid, profile in profiles.items():
        try:
            _profile_config({}, profile.get("config", {}))
        except Exception:  # a hand-edited file can hold anything; loading must not stop on it
            refused.append(pid)
    return refused


def _load_profiles() -> None:
    global _profiles
    if _PROFILES_FILE.exists():
        try:
            data = json.loads(_PROFILES_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Profiles must be an object of profile objects")
            valid = {pid: profile for pid, profile in data.items() if isinstance(profile, dict)}
            if len(valid) != len(data):
                logging.error("Skipped %d invalid entries of %s. %s", len(data) - len(valid), _PROFILES_FILE.name,
                              _set_aside(_PROFILES_FILE, move=False))
            refused = _refused_profiles(valid)
            if refused:  # kept as they are: nothing scans with them until they are saved again
                logging.error("Kept %d profile(s) of %s that this release refuses (Nmap options, or a technique or ports "
                              "outside the structured fields); scheduled scans that use them are disabled when due. %s",
                              len(refused), _PROFILES_FILE.name, _set_aside(_PROFILES_FILE, move=False))
            with _profiles_lock:
                _profiles = valid
            return
        except Exception:
            logging.error("Could not load %s; starting without profiles. %s", _PROFILES_FILE.name,
                          _set_aside(_PROFILES_FILE, move=True))
    with _profiles_lock:
        _profiles = {}


def _store_profiles(updated: dict) -> None:
    """Write the changed profiles, then publish them: a failed write must leave the running dashboard as it was.
    The caller holds `_profiles_lock` and passes a new dictionary."""
    global _profiles
    _write_json(_PROFILES_FILE, updated)
    _profiles = updated


# ── Schedules persistence ─────────────────────────────────────────────────────

_SCHEDULES_FILE = _DATA_DIR / "web_ui_schedules.json"
_schedules: dict = {}   # id -> schedule dict
_schedules_lock  = threading.Lock()

# Track last-run time per schedule so we don't double-fire
_schedule_last_run: dict = {}
_schedule_last_run_lock = threading.Lock()
# The scan each schedule started last, so a schedule never overlaps its own previous run. Only the
# scheduler thread uses these two.
_schedule_jobs: dict = {}
_schedule_overlap_logged: set = set()


def _holds_options(record: dict) -> bool:
    """Whether a stored record carries Nmap options as text, which the dashboard no longer accepts."""
    try:
        if "nmap_flags" in record:
            _refuse_options(record["nmap_flags"])
    except ValueError:
        return True
    return False


def _load_schedules() -> None:
    global _schedules
    if _SCHEDULES_FILE.exists():
        try:
            data = json.loads(_SCHEDULES_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Schedules must be an object")
            valid = {sid: sched for sid, sched in data.items()
                     if isinstance(sid, str) and isinstance(sched, dict)}
            if len(valid) != len(data):
                logging.error("Skipped %d invalid entries of %s. %s", len(data) - len(valid), _SCHEDULES_FILE.name,
                              _set_aside(_SCHEDULES_FILE, move=False))
            held = [sid for sid, sched in valid.items() if _holds_options(sched)]
            if held:  # kept as they are: each is disabled when it comes due
                logging.error("Kept %d schedule(s) of %s that carry Nmap options, which the dashboard no longer accepts. %s",
                              len(held), _SCHEDULES_FILE.name, _set_aside(_SCHEDULES_FILE, move=False))
            data = valid
            with _schedules_lock:
                _schedules = data
            # Restore last_run times so schedules don't fire immediately on restart
            with _schedule_last_run_lock:
                _schedule_last_run.clear()
                for sid, sched in data.items():
                    lr = sched.get("last_run")
                    if isinstance(lr, str) and lr:
                        try:
                            restored = datetime.fromisoformat(lr.replace("Z", "+00:00"))
                            if restored.tzinfo is None:
                                restored = restored.replace(tzinfo=timezone.utc)
                            _schedule_last_run[sid] = restored.astimezone(timezone.utc)
                        except (ValueError, TypeError, OverflowError):
                            pass
            return
        except Exception:
            logging.error("Could not load %s; starting without schedules. %s", _SCHEDULES_FILE.name,
                          _set_aside(_SCHEDULES_FILE, move=True))
    with _schedules_lock:
        _schedules = {}
    with _schedule_last_run_lock:
        _schedule_last_run.clear()


def _store_schedules(updated: dict) -> None:
    """Write the changed schedules, then publish them, like `_store_profiles`. The caller holds `_schedules_lock`."""
    global _schedules
    _write_json(_SCHEDULES_FILE, updated)
    _schedules = updated


def _save_schedules() -> None:
    """Save what the scheduler already recorded in memory: a started run or a disabled schedule holds without the file."""
    with _schedules_lock:
        _write_json(_SCHEDULES_FILE, _schedules)


def _store_profiles_and_schedules(profiles: dict, schedules: dict) -> None:
    """Store a profile change together with the schedules it turns off. The schedules go first, so an interruption
    between the two files never leaves one enabled on a profile it was not checked against. The caller holds both locks."""
    previous = _schedules
    _store_schedules(schedules)
    try:
        _store_profiles(profiles)
    except Exception:
        try:
            _store_schedules(previous)
        except Exception as error:
            logging.error("A profile change was not saved, and the schedules it turned off stay off (%s)", type(error).__name__)
        raise


# ── Per-scan job ──────────────────────────────────────────────────────────────

class ScanJob:
    def __init__(self, scan_id: str, target: str, config: dict):
        self.id          = scan_id
        self.target      = target
        self.config      = config
        self.status      = "running"
        self.started_at  = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.finished_at = ""
        self.error       = ""
        self.language    = i18n.current()  # of the dashboard or the schedule that started it
        self._lock       = threading.RLock()
        self._stop_flag  = threading.Event()
        self._hosts: dict[str, dict] = {}
        self._web_findings = {}
        self._web_coverage = []
        self._web_checkpoints = {}
        self._network_results = {}
        self._lookup_results = {}
        self._targets = None
        self._target_names = {}
        self._completed_hosts = set()
        # Nmap's own record of each port scan this job ran, for the e-mail report; kept across resumes.
        self._nmap_commands: list[str] = []
        self.resume_count = 0
        self._progress = {"phase": "preparing", "detail": "Preparing scan", "percent": None,
                          "completed": None, "total": None, "host": "",
                          "target_index": 0, "targets_completed": 0, "targets_total": None,
                          "revision": 0}

    @property
    def public_target(self) -> str:
        """The target as it is shown and exported: query values, userinfo and fragments of a URL are redacted. The scan
        itself runs, resumes and re-runs with `self.target` and `self.config["target"]`, which stay as typed."""
        return redact_target(self.target)

    def _publish_progress(self):
        with self._lock:
            event = {"scan_id": self.id, "level": "__scan_progress__", "msg": "", "ts": "",
                     "progress": deepcopy(self._progress), "status": self.status,
                     "finished_at": self.finished_at}
        _broadcast(event)

    def set_progress(self, phase, detail, *, percent=None, completed=None, total=None,
                     host=None, target_index=None, targets_completed=None, targets_total=None):
        if percent is not None:
            percent = float(percent)
            percent = max(0.0, min(100.0, percent)) if math.isfinite(percent) else None
        with self._lock:
            if self.status not in ("running", "stopping"):
                return
            self._progress.update(phase=phase, detail=detail, percent=percent,
                                  completed=completed, total=total)
            for key, value in (("host", host), ("target_index", target_index),
                               ("targets_completed", targets_completed), ("targets_total", targets_total)):
                if value is not None:
                    self._progress[key] = value
            self._progress["revision"] += 1
        self._publish_progress()

    def complete_target(self):
        with self._lock:
            if self.status not in ("running", "stopping"):
                return
            self._progress["targets_completed"] += 1
            self._progress["revision"] += 1
        self._publish_progress()

    def should_stop(self) -> bool:
        return self._stop_flag.is_set()

    def request_stop(self) -> None:
        self._stop_flag.set()
        with self._lock:
            if self.status == "running":
                self.status = "stopping"
            self._progress["revision"] += 1
        self._publish_progress()

    def mark_done(self, status: str = "completed") -> None:
        with self._lock:
            self.status      = status
            self.finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self._progress.update(phase=status, detail={"completed": "Scan completed",
                                                       "partial": "Finished with incomplete coverage",
                                                       "stopped": "Scan stopped"}.get(status, status))
            for host in self._hosts.values():
                if host.get("scan_status") == "scanning":
                    host["scan_status"] = status
            if status == "completed":
                self._progress["percent"] = 100.0
                # A completed scan cannot be resumed, so its Nmap results and caches only hold memory
                # (about 15 MB for a /24 with -sV -O), and up to 100 finished jobs are kept.
                self._network_results.clear()
                self._lookup_results.clear()
                self._web_checkpoints.clear()
                self._targets = None
                self._target_names = {}
            self._progress["revision"] += 1
        self._publish_progress()

    def mark_error(self, msg: str) -> None:
        with self._lock:
            self.status      = "error"
            self.error       = msg
            self.finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for host in self._hosts.values():
                if host.get("scan_status") == "scanning":
                    host["scan_status"] = "error"
            self._progress.update(phase="error", detail="Scan failed")
            self._progress["revision"] += 1
        self._publish_progress()

    def get_or_create_host(self, ip: str) -> dict:
        with self._lock:
            if ip not in self._hosts:
                self._hosts[ip] = {
                    "ip": ip, "mac": "", "vendor": "", "os": "",
                    "ports": [], "vulns": [],
                    "scan_status": "scanning",
                    "scan_id":     self.id,
                }
            return self._hosts[ip]

    def mark_host_done(self, ip: str, status: str = "completed") -> None:
        with self._lock:
            if ip in self._hosts:
                self._hosts[ip]["scan_status"] = status

    def hosts_list(self) -> list:
        with self._lock:
            return deepcopy(list(self._hosts.values()))

    def host_observations(self) -> list:
        """What `/api/hosts` needs to choose between the scans of a host, without copying ports and CVEs: for each host
        its key, address, time, whether a port scan saw it, and its scan and lookup status."""
        with self._lock:
            # Only a port scan sets lookup_status. A web-only scan sets observed_at too, but it saw no ports or CVEs.
            return [(key, host["ip"], host.get("observed_at") or self.finished_at or self.started_at,
                     "lookup_status" in host or bool(host.get("ports")),
                     {"scan_id": host.get("scan_id"), "scan_status": host.get("scan_status"),
                      "lookup_status": host.get("lookup_status", "not_run")})
                    for key, host in self._hosts.items()]

    def host_copy(self, key: str) -> dict:
        with self._lock:
            return deepcopy(self._hosts[key])

    def waiting_targets(self) -> list:
        """The targets a running scan has not reached yet, in scan order and redacted like `public_target`."""
        with self._lock:
            if self.status != "running" or self._targets is None:
                return []
            first = self._progress["target_index"]
            queue = self._targets[first:first + _MAX_WAITING_LISTED]
            return [redact_target(target) for target in queue if target not in self._hosts]

    def record_nmap_command(self, command: str) -> None:
        with self._lock:
            if command and command not in self._nmap_commands:
                self._nmap_commands.append(command)

    def nmap_commands(self) -> list:
        with self._lock:
            return list(self._nmap_commands)

    def add_web_finding(self, ip, endpoint, result):
        result = deepcopy(result)
        result.update(scan_id=self.id, host=ip, endpoint=redact_target(endpoint))
        with self._lock:
            self._web_findings[result["id"]] = result
            host = self.get_or_create_host(ip)
            host["web_finding_count"] = sum(row["host"] == ip for row in self._web_findings.values())
        _broadcast({"scan_id": self.id, "level": "__web_finding__", "msg": "", "finding_id": result["id"]})

    def web_findings(self, full=False):
        with self._lock:
            rows = deepcopy(list(self._web_findings.values()))
        if full:
            return rows
        return [{key: row.get(key) for key in ("id", "scan_id", "host", "endpoint", "type", "url", "parameter", "severity", "confidence", "evidence", "observed_at", "verification")}
                | {"title": row.get("details", {}).get("title", row["type"])} for row in rows]

    def web_finding(self, finding_id):
        with self._lock:
            return deepcopy(self._web_findings.get(finding_id))

    def set_web_verification(self, finding_id, result):
        with self._lock:
            if finding_id in self._web_findings:
                self._web_findings[finding_id]["verification"] = deepcopy(result)
                if result.get("status") != "running":
                    history = self._web_findings[finding_id].setdefault("verification_history", [])
                    history.append(deepcopy(result))
                    del history[:-10]
        _broadcast({"scan_id": self.id, "level": "__web_finding__", "msg": "", "finding_id": finding_id})

    def add_web_coverage(self, ip, endpoint, summary):
        with self._lock:
            public_endpoint = redact_target(endpoint)
            self._web_coverage = [row for row in self._web_coverage
                                  if (row["host"], row["endpoint"]) != (ip, public_endpoint)]
            self._web_coverage.append({"host": ip, "endpoint": public_endpoint, **deepcopy(summary)})
            statuses = [row["status"] for row in self._web_coverage if row["host"] == ip]
            self._hosts[ip]["web_status"] = "completed" if all(s == "completed" for s in statuses) else "partial"

    def to_dict(self) -> dict:
        with self._lock:
            # Counted in place: /api/scans is polled for every job, and copying each host with its CVEs
            # only to count them was most of that work.
            host_count = len(self._hosts)
            port_count = sum(len(host["ports"]) for host in self._hosts.values())
            vuln_count = sum(len(host["vulns"]) for host in self._hosts.values())
            status = self.status
            finished_at = self.finished_at
            error = self.error
            progress = deepcopy(self._progress)
            web_count = len(self._web_findings)
            web_coverage = deepcopy(self._web_coverage)
            # The scan thread adds keys to the config under this lock; iterating it outside would raise.
            config = {k: deepcopy(v) for k, v in self.config.items() if k != "api_key"}
        if isinstance(config.get("target"), str):
            config["target"] = redact_target(config["target"])
        return {
            "id":          self.id,
            "target":      self.public_target,
            "config":      config,
            "status":      status,
            "started_at":  self.started_at,
            "finished_at": finished_at,
            "error":       error,
            "host_count":  host_count,
            "port_count":  port_count,
            "vuln_count":  vuln_count,
            "progress":    progress,
            "web_finding_count": web_count,
            "web_coverage": web_coverage,
            "resume_count": self.resume_count,
            "can_resume": status in ("partial", "stopped", "error"),
            "resume_web_options": _resume_web_options(self) if status in ("partial", "stopped", "error") and self.config.get("scan_web") else None,
        }

    def to_full_dict(self) -> dict:
        with self._lock:
            hosts = deepcopy(list(self._hosts.values()))
            base_dict = self.to_dict()

        structured_hosts = []
        for h in hosts:
            sh = {
                "ip": h.get("ip", ""),
                "mac": h.get("mac", ""),
                "vendor": h.get("vendor", ""),
                "os": h.get("os", ""),
                "ports": [],
                "scan_status": h.get("scan_status", ""),
                "lookup_status": h.get("lookup_status", "not_run"),
            }
            mapped_vulns = []
            for p in h.get("ports", []):
                port_num = p.get("port")
                port_vulns = []
                for v in h.get("vulns", []):
                    if v.get("port") == port_num and v.get("protocol", "tcp") == p.get("protocol", "tcp"):
                        port_vulns.append(v)
                        if v not in mapped_vulns:
                            mapped_vulns.append(v)
                sh["ports"].append({
                    "port": p.get("port"),
                    "service": p.get("service"),
                    "product": p.get("product"),
                    "version": p.get("version"),
                    "protocol": p.get("protocol", "tcp"),
                    "vulnerabilities": port_vulns
                })

            unmapped = [v for v in h.get("vulns", []) if v not in mapped_vulns]
            if unmapped:
                sh["unmapped_vulnerabilities"] = unmapped
            structured_hosts.append(sh)

        base_dict["hosts"] = structured_hosts
        base_dict["web_findings"] = self.web_findings(full=True)
        return base_dict

# ── Global scan registry + SSE ────────────────────────────────────────────────

_scans: dict[str, ScanJob] = {}
_scans_lock   = threading.Lock()
_sse_subscribers: list = []
_sse_subscribers_lock = threading.Lock()
_log_history: list = []
_log_history_lock = threading.Lock()
# Every history entry gets the next id, so a client can resume where it stopped (see api_events). The counter
# starts from the clock, not from zero: a restarted dashboard then never reuses an id a still-open page has seen.
_log_seq = time.time_ns() // 1000
_MAX_LOG_HISTORY = 5000
# The largest body a dashboard route accepts. Every route takes a small JSON object (the longest fields are a
# target of 8,192 and a port list of 2,048 characters); sign-in and the account route keep their own 4,096 bytes.
_MAX_REQUEST_BYTES = 1024 * 1024
_MAX_COMPLETED_SCANS = 100
_MAX_WAITING_LISTED = 250  # /api/scans is polled every 1.5 seconds; a /16 has 65,536 targets
_web_verifications_running = 0


def _broadcast(event: dict) -> None:
    global _log_seq
    with _log_history_lock:
        if event.get("level") != "__scan_progress__":
            _log_seq += 1
            event = {**event, "id": _log_seq}
            _log_history.append(event)
            if len(_log_history) > _MAX_LOG_HISTORY:
                del _log_history[:len(_log_history) - _MAX_LOG_HISTORY]
        with _sse_subscribers_lock:
            for q in _sse_subscribers:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    # A slow dashboard must not block scans or grow memory forever.
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        pass
                    q.put_nowait(event)


def _resume_point(*candidates):
    """The log id an event stream resumes after: the first candidate (`Last-Event-ID` header, then the `after`
    parameter) that is 1 to 18 ASCII digits. None means no resume point, so only later entries are sent."""
    for raw in candidates:
        if isinstance(raw, str) and 0 < len(raw) <= 18 and raw.isascii() and raw.isdigit():
            return int(raw)
    return None


def _log_entry(entry: dict, language) -> dict:
    """An entry as a page in `language` shows it. The history keeps the message itself, so every page that reads it,
    now or later, gets the line in its own language."""
    return {**entry, "msg": i18n.in_language(entry.get("msg", ""), language)}


def _sse_frame(entry: dict, language=None) -> str:
    # Progress events are not retained, so they have no id and cannot be resumed.
    return (f"id: {entry['id']}\n" if "id" in entry else "") + f"data: {json.dumps(_log_entry(entry, language))}\n\n"


def _register_scan(job: ScanJob) -> None:
    with _scans_lock:
        _scans[job.id] = job
        # Prune oldest completed/error scans if over limit
        done = [(k, v) for k, v in _scans.items()
                if v.status in ("completed", "error", "partial", "stopped")]
        if len(done) > _MAX_COMPLETED_SCANS:
            done.sort(key=lambda x: x[1].finished_at)
            for k, _ in done[:len(done) - _MAX_COMPLETED_SCANS]:
                del _scans[k]


def _get_scan(scan_id: str) -> Optional[ScanJob]:
    with _scans_lock:
        return _scans.get(scan_id)


def _all_scans() -> list[ScanJob]:
    with _scans_lock:
        return list(_scans.values())


# ── WebLogger ─────────────────────────────────────────────────────────────────

def _log_text(message):
    return i18n.cleaned(message if isinstance(message, i18n.Message) else str(message), partial(printable, multiline=True))


class WebLogger:
    _LEVEL_MAP = {"info": "info", "error": "error", "warning": "warning", "success": "success"}

    def __init__(self, scan_id: str):
        self.scan_id = scan_id

    def logger(self, exception_: str, message: str) -> None:
        level = self._LEVEL_MAP.get(exception_, "info")
        _broadcast({
            "scan_id": self.scan_id,
            "ts":      datetime.now(timezone.utc).strftime("%H:%M:%S"),
            "level":   level,
            "msg":     _log_text(message),
        })


# ── NullConsole ───────────────────────────────────────────────────────────────

class _NullStatus:
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def start(self): pass
    def stop(self): pass
    def update(self, *_, **__): pass


class NullConsole:
    def status(self, *_, **__): return _NullStatus()
    def print(self, *_, **__): pass


# ── Notifications ─────────────────────────────────────────────────────────────

def _notification_gettext(scan_language=None):
    """Translator for notification bodies, independent of any request's language.

    These are built minutes later on a background thread, so they use the
    operator's configured notification language, falling back to the language
    of the scan and then to the server's resolved language. A fresh translation
    object is used rather than autopwn_suite.i18n.install() so this never mutates
    the process-wide builtins._ that concurrent requests rely on.
    """
    lang = _get_setting("language")
    if not isinstance(lang, str) or lang not in i18n.SUPPORTED_LANGUAGES:
        lang = scan_language or i18n.resolve_language()
    translation = gettext.translation(
        i18n.DOMAIN, localedir=str(i18n.LOCALE_DIR), languages=[lang], fallback=True
    )
    return translation.gettext


# xgettext cannot read calls inside f-strings, so the notification texts that tr() translates there are listed here.
# test_i18n.py checks that every tr("...") message of this module is listed and present in the Turkish catalog.
_NOTIFICATION_MESSAGES = (
    N_('CVE'),
    N_('CVSS'),
    N_('Command:'),
    N_('Description'),
    N_('Error:'),
    N_('Finding'),
    N_('Finished:'),
    N_('Host: {ip}'),
    N_('Hosts Discovered ({count})'),
    N_('MAC:'),
    N_('No hosts were found during this scan.'),
    N_('No open ports found.'),
    N_('OS:'),
    N_('Open Ports'),
    N_('Parameter'),
    N_('Port'),
    N_('Product'),
    N_('Scan ID:'),
    N_('Scan Report'),
    N_('Service'),
    N_('Severity'),
    N_('Started:'),
    N_('Status:'),
    N_('Target:'),
    N_('URL'),
    N_('Vendor:'),
    N_('Version'),
    N_('Vulnerabilities'),
    N_('Web findings'),
)


# Web finding severities, most severe first. The first three count as a vulnerability for "On vulnerabilities found".
# Most advisories and observations are below them: missing headers, directory listings, an untrusted CA, a reflected Host.
_WEB_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _vulnerabilities_found(hosts: list, web_findings: list) -> bool:
    """Whether a finished scan is reported under "On vulnerabilities found"."""
    return any(host["vulns"] for host in hosts) or any(row["severity"] in _WEB_SEVERITIES[:3] for row in web_findings)


def _webhook_body(style, event, lines):
    """The body of a delivery: the event itself, or its `lines` in the form Slack or Teams expects of an incoming webhook.

    The lines hold a target someone typed, so neither service may read markup in them: Slack takes a mention or a link
    only from an unescaped "<", and Teams renders Markdown in a TextBlock but not in a RichTextBlock."""
    if style == "slack":
        text = "\n".join(lines).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return {"text": text, "mrkdwn": False}
    if style == "teams":
        blocks = [{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": line, "weight": "Default" if i else "Bolder"}]}
                  for i, line in enumerate(lines)]
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.2", "body": blocks}}]}
    return event


def _post_webhook(cfg, event, lines):
    """POST an event; a redirect is a failed delivery, since a 307/308 would re-send it to whatever host the Location names.

    With a secret the request is signed: the HMAC covers the time and the exact bytes of the body, so a receiver can
    refuse a forged request and an old one that is sent again."""
    body = json.dumps(_webhook_body(cfg.get("format"), event, lines)).encode()
    headers = {"Content-Type": "application/json"}
    if cfg.get("secret"):
        stamp = str(int(time.time()))
        digest = hmac.new(cfg["secret"].encode(), stamp.encode() + b"." + body, "sha256").hexdigest()
        headers |= {"X-AutoPWN-Timestamp": stamp, "X-AutoPWN-Signature": f"sha256={digest}"}
    response = _requests.post(cfg["url"], data=body, headers=headers, timeout=10, allow_redirects=False)
    response.raise_for_status()
    if response.status_code // 100 == 3:
        raise _requests.HTTPError(response=response)
    return response


def _send_webhook(job: ScanJob) -> None:
    with _notification_operation(job) as allowed:
        if allowed:
            _deliver_webhook(job)


def _deliver_webhook(job: ScanJob) -> None:
    cfg = _get_setting("webhook")
    if not cfg or not cfg.get("enabled") or not cfg.get("url"):
        return
    if not REQUESTS_AVAILABLE:
        return

    hosts = job.hosts_list()
    web_findings = job.web_findings()

    # Send if ANY matching condition is enabled
    should_send = False
    if job.status == "completed" and cfg.get("on_complete"):
        should_send = True
    if job.status in ("error", "partial") and cfg.get("on_error"):
        should_send = True
    if cfg.get("on_vuln_found") and _vulnerabilities_found(hosts, web_findings):
        should_send = True
    if not should_send:
        return

    payload = {
        "event":      "scan_" + job.status,
        "scan_id":    job.id,
        "target":     job.public_target,
        "host_count": len(hosts),
        "vuln_count": sum(len(h["vulns"]) for h in hosts),
        "web_finding_count": len(web_findings),
        "started_at": job.started_at,
        "finished_at":job.finished_at,
        "error":      job.error,
        "timestamp":  datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    tr = _notification_gettext(job.language)
    lines = [f"[AutoPWN] Scan {job.status.upper()} — {job.public_target}",
             tr("Hosts Discovered ({count})").format(count=payload["host_count"]),
             f'{tr("Vulnerabilities")}: {payload["vuln_count"]}',
             f'{tr("Web findings")}: {payload["web_finding_count"]}']
    if job.error:
        lines.append(f'{tr("Error:")} {job.error}')
    try:
        _post_webhook(cfg, payload, lines)
    except Exception as e:
        _log(job, N_("[*] Webhook delivery failed: {error}").format(error=delivery_error_summary(e)), "warning")


@contextmanager
def _smtp_connection(cfg):
    port = int(cfg.get("smtp_port", 587))
    factory = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
    context = ssl.create_default_context()
    tls_options = {"context": context} if port == 465 else {}
    with factory(cfg["smtp_host"], port, timeout=30, **tls_options) as srv:
        srv.ehlo()
        if port != 465:
            srv.starttls(context=context)
            srv.ehlo()
        if cfg.get("username") and cfg.get("password"):
            srv.login(cfg["username"], cfg["password"])
        yield srv


def _send_email(job: ScanJob) -> None:
    with _notification_operation(job) as allowed:
        if allowed:
            _deliver_email(job)


def _deliver_email(job: ScanJob) -> None:
    cfg = _get_setting("email")
    if not cfg or not cfg.get("enabled"):
        return
    if not cfg.get("smtp_host") or not cfg.get("to_addr"):
        return

    hosts     = job.hosts_list()
    web_findings = job.web_findings()

    # Send if ANY matching condition is enabled
    should_send = False
    if job.status == "completed" and cfg.get("on_complete"):
        should_send = True
    if job.status in ("error", "partial") and cfg.get("on_error"):
        should_send = True
    if cfg.get("on_vuln_found") and _vulnerabilities_found(hosts, web_findings):
        should_send = True
    if not should_send:
        return

    _e = _html.escape
    tr = _notification_gettext(job.language)
    target = job.public_target
    subject = f"[AutoPWN] Scan {job.status.upper()} — {target}"

    # The targets and options of the port scans that ran, from Nmap's own record, not rebuilt from the form: the scanner
    # drops -sS, -O and the evasion options without root, and a web-only scan runs no Nmap at all.
    command_html = "".join(f'<p><strong>{tr("Command:")}</strong> {_e(command)}</p>' for command in job.nmap_commands())

    favicon_path = _STATIC_DIR / "favicon.ico"
    _icon_data = None
    logo_html = ""
    if favicon_path.exists():
        try:
            _icon_data = favicon_path.read_bytes()
            logo_html = '<img src="cid:autopwn_icon" style="width: 40px; height: 40px; display: block;" alt="Logo">'
        except Exception:
            pass

    html = f"""<!DOCTYPE html><html><head><title>{tr("Scan Report")} - {_e(target)}</title>
    <style>
      body{{font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; padding: 20px; color: #333; line-height: 1.5;}}
      h1, h2, h3, h4{{color: #111; margin-bottom: 8px;}}
      table{{width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 13px;}}
      th, td{{border: 1px solid #ddd; padding: 10px; text-align: left;}}
      th{{background-color: #f5f5f5;}}
      .meta{{background: #f9f9f9; padding: 15px; border-radius: 6px; margin-bottom: 20px; border: 1px solid #eee;}}
      .meta p{{margin: 5px 0;}}
      .sev-critical{{color: #d32f2f; font-weight: bold;}}
      .sev-high{{color: #f57c00; font-weight: bold;}}
      .sev-medium{{color: #fbc02d; font-weight: bold;}}
      .sev-low{{color: #388e3c; font-weight: bold;}}
      .sev-unknown{{color: #777;}}
    </style>
    </head><body>
    <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom: 20px; border-bottom: 2px solid #eee; padding-bottom: 10px;">
      <tr>
        <td width="50" valign="middle">
          {logo_html}
        </td>
        <td valign="middle">
          <h1 style="margin: 0; color: #111; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;">AutoPWN Suite
            <span style="color: #777; font-weight: normal;">— {tr("Scan Report")}</span></h1>
        </td>
      </tr>
    </table>
    <div class="meta">
      <p><strong>{tr("Target:")}</strong> {_e(target)}</p>
      <p><strong>{tr("Scan ID:")}</strong> {_e(job.id)}</p>
      <p><strong>{tr("Status:")}</strong> {_e(job.status)}</p>
      {command_html}
      <p><strong>{tr("Started:")}</strong> {_e(job.started_at)}</p>
      <p><strong>{tr("Finished:")}</strong> {_e(job.finished_at or 'N/A')}</p>
    </div>
    """
    if job.error:
        html += f'<div class="meta" style="border-color:#ff3f4f;"><p style="color:#ff3f4f;"><strong>{tr("Error:")}</strong> {_e(job.error)}</p></div>'

    html += f'<h2>{tr("Hosts Discovered ({count})").format(count=len(hosts))}</h2>\n'

    if hosts:
        for h in hosts:
            html += f'<h3>{tr("Host: {ip}").format(ip=_e(h.get("ip", "")))}</h3>\n'
            html += (f'<div class="meta"><p><strong>{tr("MAC:")}</strong> {_e(h.get("mac") or "—")} &nbsp;|&nbsp; '
                     f'<strong>{tr("OS:")}</strong> {_e(h.get("os") or "—")} &nbsp;|&nbsp; '
                     f'<strong>{tr("Vendor:")}</strong> {_e(h.get("vendor") or "—")}</p></div>\n')
            if h.get("ports"):
                html += (f'<h4>{tr("Open Ports")}</h4><table><tr><th>{tr("Port")}</th><th>{tr("Service")}</th>'
                         f'<th>{tr("Product")}</th><th>{tr("Version")}</th></tr>\n')
                for p in h.get("ports", []):
                    html += f"<tr><td>{_e(str(p.get('port','')))}</td><td>{_e(p.get('service',''))}</td><td>{_e(p.get('product',''))}</td><td>{_e(p.get('version',''))}</td></tr>\n"
                html += "</table>\n"
            elif job.config.get("scan_ports", True):  # a web-only scan did not look for ports
                html += f'<p>{tr("No open ports found.")}</p>\n'

            vulns = h.get("vulns", [])
            if vulns:
                html += (f'<h4>{tr("Vulnerabilities")}</h4><table><tr><th>{tr("CVE")}</th><th>{tr("Severity")}</th>'
                         f'<th>{tr("CVSS")}</th><th>{tr("Description")}</th></tr>\n')
                for v in vulns:
                    sev = _e(v.get("severity", "unknown").lower())
                    html += (f"<tr><td>{_e(v.get('cve',''))}</td><td class=\"sev-{sev}\">{_e(v.get('severity', '').upper())}</td>"
                             f"<td>{_e(str(v.get('cvss', '—')))}</td><td>{_e(v.get('description',''))}</td></tr>\n")
                html += "</table>\n"

            # The mail leaves the dashboard, so every query value is redacted as in the target above. The evidence is the
            # scanner's own sentence; it tells apart findings that share a title, such as two missing headers.
            rows = [row for row in web_findings if row["host"] == h.get("ip")]
            if rows:
                html += (f'<h4>{tr("Web findings")}</h4><table><tr><th>{tr("Severity")}</th><th>{tr("Finding")}</th>'
                         f'<th>{tr("URL")}</th><th>{tr("Parameter")}</th><th>{tr("Description")}</th></tr>\n')
                for row in sorted(rows, key=lambda row: _WEB_SEVERITIES.index(row["severity"])):
                    html += (f"<tr><td class=\"sev-{_e(row['severity'])}\">{_e(row['severity'].upper())}</td><td>{_e(row['title'])}</td>"
                             f"<td>{_e(redact_target(row['url']))}</td><td>{_e(row['parameter'] or '—')}</td>"
                             f"<td>{_e(redact_text(row['evidence']))}</td></tr>\n")
                html += "</table>\n"
            html += '<hr style="border:0; border-top:2px dashed #eee; margin:30px 0;">\n'
    else:
        html += f'<p>{tr("No hosts were found during this scan.")}</p>\n'

    html += "</body></html>"

    try:
        from email.mime.image import MIMEImage
        msg = MIMEMultipart("related")
        msg["From"]    = cfg.get("from_addr") or cfg.get("username", "")
        msg["To"]      = cfg["to_addr"]
        msg["Subject"] = subject
        msg.attach(MIMEText(html, "html"))
        if _icon_data:
            icon_part = MIMEImage(_icon_data, _subtype="x-icon")
            icon_part.add_header("Content-ID", "<autopwn_icon>")
            icon_part.add_header("Content-Disposition", "inline", filename="favicon.ico")
            msg.attach(icon_part)

        with _smtp_connection(cfg) as srv:
            srv.sendmail(msg["From"], [cfg["to_addr"]], msg.as_string())
    except Exception as e:
        _log(job, N_("[*] Email notification failed: {error}").format(error=delivery_error_summary(e)), "warning")


def _notify(job: ScanJob) -> None:
    if _notifications_offline(job):
        return
    threading.Thread(target=_send_webhook, args=(job,), daemon=True).start()
    threading.Thread(target=_send_email,   args=(job,), daemon=True).start()


# ── Scan engine ───────────────────────────────────────────────────────────────

def _log(job: ScanJob, msg: str, level: str = "info", **fields) -> None:
    _broadcast({
        "scan_id": job.id,
        "ts":      datetime.now(timezone.utc).strftime("%H:%M:%S"),
        "level":   level,
        "msg":     _log_text(msg),
        **fields,
    })


def _log_end(job: ScanJob, outcome: str) -> None:
    ended = {"completed": _("[+] Scan {scan_id} completed."), "partial": _("[+] Scan {scan_id} partial."),
             "stopped": _("[+] Scan {scan_id} stopped.")}[outcome]
    _log(job, ended.format(scan_id=job.id[:8]), "success" if outcome == "completed" else "warning")


def _build_nmap_flags(config: dict) -> str:
    """Build the Nmap arguments from the structured fields of a config that _profile_config has validated
    (scan_technique, ports, version_intensity, os_detection). Each is a fixed option name or a value without
    whitespace that cannot start an option, so the string splits back into exactly these arguments."""
    parts = []
    if config.get("scan_technique"):
        parts.append(config["scan_technique"])
    if config.get("ports"):
        parts.append(f"-p {config['ports']}")
    vi = config.get("version_intensity")
    if vi is not None and vi != "":
        parts.append(f"--version-intensity {vi}")
    if config.get("os_detection"):
        parts.append("-O")
    return " ".join(parts)


def _run_scan(job: ScanJob) -> None:
    i18n.use(job.language)
    log  = WebLogger(job.id)
    had_failures = False
    lookup = None

    try:
        job.set_progress("preparing", "Preparing scan")
        config = job.config
        target = config["target"]
        mode = config.get("mode", "normal")
        speed = int(config.get("speed", 3))
        scan_type = config.get("scan_type") or None
        nmap_flags = config.get("nmap_flags", "")
        api_key = config.get("api_key") or _get_setting("nist_api_key") or None
        host_timeout = int(config.get("host_timeout", 240))
        scan_ports = config.get("scan_ports", True)
        scan_vulns = config.get("scan_vulns", True)
        skip_discovery = config.get("skip_discovery", False)
        source = "offline" if _offline_enabled() else config.get("vulnerability_source", "auto")
        if source == "offline":
            nmap_flags = (nmap_flags + " -n").strip()
            with job._lock:
                config["vulnerability_source"] = "offline"
        if config.get("scan_web") and not scan_ports:
            from urllib.parse import urlsplit

            from rich.console import Console

            from autopwn_suite.web.webvuln import target_urls
            endpoint = target_urls(target)[0]
            ip = urlsplit(endpoint).hostname
            job.get_or_create_host(ip)
            failed = _run_host_web(job, ip, [target], log, Console(file=io.StringIO()))
            job.complete_target()
            outcome = "stopped" if job.should_stop() else "partial" if failed else "completed"
            _log_end(job, outcome)
            job.mark_done(outcome)
            return
        if scan_vulns:
            lookup = VulnerabilityLookup(source, _VULNERABILITY_DB)
            if lookup.local:
                with job._lock:
                    config["vulnerability_database_updated_at"] = lookup.local.metadata["updated_at"]
                _log(job, _("[*] Using local NVD database updated {updated_at}; findings are possible vulnerabilities.").format(
                    updated_at=lookup.local.metadata["updated_at"]))
            elif source == "auto" and not database_status(_VULNERABILITY_DB)["ready"]:
                # Only a recommendation: the first download is the operator's choice (Settings).
                _log(job, _("[*] Tip: there is no local NVD database. Download it in Settings (Offline vulnerability "
                            "database): auto scans then search it instead of NVD, faster and without NVD's rate limit, "
                            "and it stays up to date automatically."))
        from rich.console import Console
        silent = Console(file=io.StringIO(), color_system=None)

        _log(job, _("[*] Starting scan on {target}").format(target=target))

        if not shutil.which("nmap"):
            _log(job, _("[-] nmap not found. Please install nmap."), "error")
            job.mark_error("nmap not found")
            return

        from autopwn_suite.scanner import DiscoverHosts, PortScan, RequestedNames, ResolveScanHosts
        from autopwn_suite.utils import ScanMode, ScanType, is_root

        # Scan mode
        scanmode = ScanMode.Normal
        if mode == "evade":
            if is_root():
                scanmode = ScanMode.Evade
                _log(job, _("[*] Evasion mode enabled"), "warning")
            else:
                _log(job, _("[*] Root required for evasion mode, using normal"), "warning")
        elif mode == "noise":
            # NoiseScan requires a dedicated long-running process and is not
            # supported from the web UI.  Fall back to normal mode.
            _log(job, _("[*] Noise mode is not supported in web UI, using normal mode"), "warning")

        # Scan type
        scantype = ScanType.ARP if is_root() else ScanType.Ping
        if scan_type == "arp":
            scantype = ScanType.ARP if is_root() else ScanType.Ping
        elif scan_type == "ping":
            scantype = ScanType.Ping

        # Host discovery
        if job._targets is not None:
            targets = list(job._targets)
        elif not skip_discovery:
            job.set_progress("discovery", "Discovering hosts", host=target)
            _log(job, _("[*] Discovering hosts on {target}").format(target=target))
            if job.should_stop():
                _log_end(job, "stopped")
                job.mark_done("stopped")
                return
            try:
                hosts_found = DiscoverHosts(target, silent, scantype, scanmode, offline=source == "offline",
                                            progress=lambda task, percent: job.set_progress("discovery", task, percent=percent),
                                            should_stop=job.should_stop, names=job._target_names)
            except ScanCancelled:
                raise
            except Exception as e:
                _log(job, _("[-] Host discovery failed ({error_type}).").format(error_type=type(e).__name__), "error")
                had_failures = True
                hosts_found = [target] if isinstance(target, str) else list(target)

            if not hosts_found:
                _log(job, _("[-] No hosts found."), "warning")
                job.mark_done()
                return

            _log(job, _("[+] {count} host(s) discovered").format(count=len(hosts_found)), "success")
            targets = hosts_found
            if not had_failures:
                job._targets = list(targets)
        else:
            targets = [target] if isinstance(target, str) else list(target)
            job._targets = list(targets)

        # Per-host
        for target_index, host_ip in enumerate(targets):
            if job.should_stop():
                _log(job, _("[*] Scan stopped by user."), "warning")
                break

            # The page ties the lines that follow to this host.
            _log(job, _("[*] Scanning {host}").format(host=host_ip), host=printable(host_ip))
            job.set_progress("port_scan", "Port and service scan", host=host_ip,
                             target_index=target_index + 1, targets_total=len(targets))
            if not scan_ports:
                job.get_or_create_host(host_ip)
                job.mark_host_done(host_ip)
                job.complete_target()
                continue

            try:
                nm = job._network_results.get(host_ip)
                if nm is None:
                    nm = PortScan(host_ip, log, speed, host_timeout, scanmode, nmap_flags,
                                  os_detection=bool(config.get("os_detection")),
                                  progress=lambda task, percent: job.set_progress("port_scan", task, percent=percent),
                                  should_stop=job.should_stop)
                    job.record_nmap_command(nm.scan_command())
            except ScanCancelled:
                raise
            except SystemExit as e:
                _log(job, _("[-] Port scan failed for {host} ({error_type}).").format(host=host_ip, error_type=type(e).__name__), "error")
                had_failures = True
                job.get_or_create_host(host_ip)
                job.mark_host_done(host_ip, "error")
                job.complete_target()
                continue
            except Exception as e:
                _log(job, _("[-] Port scan failed for {host} ({error_type}).").format(host=host_ip, error_type=type(e).__name__), "error")
                had_failures = True
                job.get_or_create_host(host_ip)
                job.mark_host_done(host_ip, "error")
                job.complete_target()
                continue
            # Nmap returns IP keys even when the request is a hostname or range.
            resolved = ResolveScanHosts(nm, host_ip)
            if not resolved:
                had_failures = True
                job.get_or_create_host(host_ip)
                job.mark_host_done(host_ip, "not_observed")
                _log(job, _("[-] No scan observation returned for {host}").format(host=host_ip), "warning")
                job.complete_target()
                continue
            timed_out = {ip for ip in resolved if ip not in job._completed_hosts
                         and str(nm[ip].get("timedout", "false")).lower() == "true"}
            if timed_out:
                # Retrying this target must run Nmap again, including when a
                # range returned a mixture of complete and timed-out hosts.
                job._network_results.pop(host_ip, None)
            else:
                job._network_results[host_ip] = nm
            for observed_ip in resolved:
                if job.should_stop():
                    break
                previous = job.get_or_create_host(observed_ip)
                if observed_ip in job._completed_hosts:
                    continue
                if observed_ip in timed_out:
                    had_failures = True
                    job.mark_host_done(observed_ip, "partial")
                    _log(job, _("[-] Nmap timed out on {host}; port coverage is incomplete. Resume to retry.").format(
                        host=observed_ip), "warning")
                    continue
                if previous.get("lookup_status") in ("completed", "skipped"):
                    host_failed = False
                else:
                    host_failed = _collect_host_results(job, nm, observed_ip, log, silent, scan_vulns, api_key, lookup=lookup)
                if config.get("scan_web"):
                    from autopwn_suite.web.webvuln import web_endpoints
                    host_data = job.get_or_create_host(observed_ip)
                    web_rows = [[observed_ip, port["port"], port["service"], port["product"], port["version"], port["protocol"]] for port in host_data["ports"]]
                    names = job._target_names.get(observed_ip) or RequestedNames(nm[observed_ip])
                    scan_data = {"scan": {observed_ip: {"tcp": nm[observed_ip].get("tcp", {})}}}
                    host_failed = _run_host_web(job, observed_ip, web_endpoints(observed_ip, web_rows, scan_data, names), log, silent,
                                                offline=source == "offline") or host_failed
                if host_failed:
                    had_failures = True
                    job.mark_host_done(observed_ip, "partial")
                elif not job.should_stop():
                    job.mark_host_done(observed_ip)
                    job._completed_hosts.add(observed_ip)
            if not job.should_stop():
                job.complete_target()

        outcome = "stopped" if job.should_stop() else "partial" if had_failures else "completed"
        _log_end(job, outcome)
        job.mark_done(outcome)

    except ScanCancelled:
        _log_end(job, "stopped")
        job.mark_done("stopped")
    except SystemExit as exc:
        # The text of an exception can quote a URL or a command line with the query secrets of the target: the job
        # log, the record and its notifications carry fixed text and the class of the exception.
        _log(job, _("[-] Scan aborted ({error_type}).").format(error_type=type(exc).__name__), "error")
        job.mark_error(f"Scan aborted ({type(exc).__name__})")
    except DatabaseUnavailable as exc:
        # The database's own errors are fixed text describing what to do.
        _log(job, _("[-] {error}").format(error=exc.args[0]), "error")
        job.mark_error(str(exc))
    except Exception as exc:
        _log(job, _("[-] Unexpected error ({error_type}).").format(error_type=type(exc).__name__), "error")
        job.mark_error(f"Unexpected error ({type(exc).__name__})")

    finally:
        if lookup is not None:
            with job._lock:
                job.config["vulnerability_source_used"] = "online" if lookup.source == "auto" else lookup.source
                if lookup.local:
                    job.config["vulnerability_database_updated_at"] = lookup.local.metadata["updated_at"]
            lookup.close()
        _broadcast({"scan_id": job.id, "level": "__scan_done__", "msg": "", "ts": ""})
        _notify(job)


def _run_host_web(job, ip, endpoints, log, console, *, offline=False):
    from autopwn_suite.web.webvuln import webvuln
    host = job.get_or_create_host(ip)
    if offline or _offline_enabled() or job.config.get("vulnerability_source") == "offline":
        with job._lock:
            host["web_status"] = "skipped_offline"
        _log(job, _("Web application checks are disabled in offline mode."), "warning")
        return False
    failed = False
    for endpoint in dict.fromkeys(endpoints):
        if job.should_stop():
            raise ScanCancelled("Web scan stopped")
        summary = {}
        with job._lock:
            if any(row["host"] == ip and row["endpoint"] == redact_target(endpoint) and row["status"] == "completed"
                   for row in job._web_coverage):
                continue
            checkpoint = job._web_checkpoints.setdefault((ip, endpoint), {})
            host["web_status"] = "scanning"
        try:
            webvuln(endpoint, log, console, controls=job.config.get("web_options"), should_stop=job.should_stop,
                    progress=lambda stage, used, budget: job.set_progress("web_checks", f"{stage} · {used}/{budget} requests", host=ip),
                    on_finding=lambda result: job.add_web_finding(ip, endpoint, result), on_complete=summary.update,
                    checkpoint=checkpoint)
        except ScanCancelled:
            if summary:
                job.add_web_coverage(ip, endpoint, summary)
            raise
        except Exception as exc:
            # A request error quotes the URL it sent, query included: the server log carries the class only.
            logging.error("Web application check failed (%s)", type(exc).__name__)
            summary = {"status": "partial", "requests": 0, "issues": ["Web checks failed; see server logs."], "target": redact_target(endpoint)}
        summary.setdefault("status", "completed")
        summary["target"] = redact_target(summary.get("target", endpoint))
        job.add_web_coverage(ip, endpoint, summary)
        failed = failed or summary["status"] != "completed"
        with job._lock:
            host["observed_at"] = datetime.now(timezone.utc).isoformat()
    job.mark_host_done(ip, "partial" if failed else "completed")
    return failed


def record_ports(job, nm, ip, rows, scan_vulns) -> list:
    """Record what Nmap observed of one host; `rows` are its open ports as AnalyseScanResults returns them."""
    h = job.get_or_create_host(ip)
    nm_host = nm[ip]
    addresses = nm_host.get("addresses", {})
    os_matches = nm_host.get("osmatch", [])
    ports = [{"port": row[1], "service": row[2], "product": row[3],
              "version": row[4], "protocol": row[5] if len(row) > 5 else "tcp"}
             for row in rows if len(row) >= 5]
    with job._lock:
        h["mac"] = addresses.get("mac", "")
        h["vendor"] = (nm_host.get("vendor") or {}).get(h["mac"], "")
        h["os"] = os_matches[0].get("name", "") if os_matches else ""
        h["ports"] = ports
        h["lookup_status"] = "not_run" if scan_vulns else "skipped"
        h["observed_at"] = datetime.now(timezone.utc).isoformat()
    return ports


def cve_finding(cve, keyword, port) -> dict:
    """One CVE of a service as the scan record and its export hold it."""
    return {"cve": cve.CVEID, "description": cve.description,
            "severity": (cve.severity or "unknown").lower(), "cvss": cve.severity_score or 0,
            "keyword": keyword, "port": port["port"], "protocol": port["protocol"],
            "categories": list(cve.categories),
            "data_source": cve.data_source, "database_updated_at": cve.database_updated_at}


def _collect_host_results(job, nm, ip, log, silent, scan_vulns, api_key, *, lookup=None) -> bool:
    """Record one actual host. Return whether its vulnerability lookup failed."""
    from autopwn_suite.nist_search import each_lookup, searchCPE, searchCVE
    from autopwn_suite.scanner import AnalyseScanResults
    from autopwn_suite.searchvuln import FindVulnerabilities, GenerateKeyword, port_cpes

    h = job.get_or_create_host(ip)
    ports = record_ports(job, nm, ip, AnalyseScanResults(nm, log, silent, ip), scan_vulns)
    for port in ports:
        _log(job, f"    ├─ {port['port']}/{port['protocol']}  {port['service']}  {port['product']} {port['version']}".rstrip())
    if not scan_vulns or not ports or job.should_stop():
        job.mark_host_done(ip, "stopped" if job.should_stop() else "completed")
        return False

    findings = []
    failed = False
    tasks = []
    for port in ports:
        cpes = port_cpes(nm, ip, port["protocol"], port["port"])
        keyword = GenerateKeyword(str(port["product"]), str(port["version"]), cpes)
        with job._lock:
            port["searched"] = bool(keyword)  # the dashboard tells "no CVEs" from "nothing to search for" by it
        if keyword:
            tasks.append((port, keyword, cpes))
    job.set_progress("vulnerabilities", "Searching service vulnerabilities" if tasks else "No searchable service versions",
                     percent=0 if tasks else 100, completed=0, total=len(tasks), host=ip)
    def find(worker, task):
        port, keyword, cpes = task
        cves = job._lookup_results.get((ip, port["port"], port["protocol"], keyword))
        if cves is None:
            cves = list(FindVulnerabilities(
                keyword, lambda term: worker.search(term, log, api_key) if worker is not None
                else searchCVE(term, log, api_key, strict=True), cpes,
                lambda product: worker.search_cpe(product, log, api_key) if worker is not None
                else searchCPE(product, log, api_key, strict=True)))
        return cves

    searches = each_lookup(lookup, find, tasks, log)
    for lookup_index, ((port, keyword, _cpes), found) in enumerate(zip(tasks, searches, strict=True)):
        if job.should_stop():
            break
        querying = (_("[*] Querying local NVD database for {port}: {keyword}") if lookup is not None and lookup.source == "offline"
                    else _("[*] Querying NIST for {port}: {keyword}"))
        _log(job, querying.format(port=f"{port['port']}/{port['protocol']}", keyword=keyword))
        job.set_progress("vulnerabilities", f"Querying {keyword}", percent=100 * lookup_index / len(tasks),
                         completed=lookup_index, total=len(tasks))
        try:
            cves = found()
            job._lookup_results[(ip, port["port"], port["protocol"], keyword)] = cves
        except Exception as exc:
            failed = True
            # The database's own errors are fixed text that says what to do; another exception's text can quote a URL.
            detail = exc.args[0] if isinstance(exc, DatabaseUnavailable) else _("lookup failed ({error_type}).").format(error_type=type(exc).__name__)
            _log(job, _("[-] CVE search error ({keyword}): {detail}").format(keyword=keyword, detail=detail), "error")
            job.set_progress("vulnerabilities", f"Lookup failed: {keyword}", percent=100 * (lookup_index + 1) / len(tasks),
                             completed=lookup_index + 1, total=len(tasks))
            continue
        for cve in cves:
            findings.append(cve_finding(cve, keyword, port))
            _log(job, f"    └─ {cve.CVEID} [{findings[-1]['severity'].upper()}] CVSS:{cve.severity_score}", "warning")
        with job._lock:
            h["vulns"] = list(findings)
        job.set_progress("vulnerabilities", f"Checked {keyword}", percent=100 * (lookup_index + 1) / len(tasks),
                         completed=lookup_index + 1, total=len(tasks))
    with job._lock:
        h["vulns"] = findings
        h["lookup_status"] = "partial" if failed or job.should_stop() else "completed"
    job.mark_host_done(ip, "stopped" if job.should_stop() else "completed")
    return failed


def _launch_scan(config: dict) -> ScanJob:
    """Create, register, and start a scan job. Returns the job, or raises _UpdateHeld while an update holds new
    scans; checked under _mode_lock, where an apply is claimed, so the two cannot overlap."""
    with _mode_lock:
        hold = _update_hold()
        if hold:
            raise _UpdateHeld(*hold)
        if _offline_enabled():
            config = dict(config, vulnerability_source="offline")
        scan_id = str(uuid.uuid4())
        job     = ScanJob(scan_id, config["target"], config)
        _register_scan(job)
        try:
            threading.Thread(target=_run_scan, args=(job,), daemon=True).start()
        except Exception as exc:
            job.mark_error(f"Could not start scan worker ({type(exc).__name__})")
            logging.error("Could not start scan worker (%s)", type(exc).__name__)
            raise
        return job


# ── Scheduler ─────────────────────────────────────────────────────────────────

def _resume_web_options(job):
    """Expand discovery/parameter caps that blocked the previous attempt."""
    from autopwn_suite.web.options import LIMITS
    controls = normalize_options(job.config.get("web_options"))
    issues = " ".join(issue for row in job._web_coverage for issue in row.get("issues", [])).lower()
    for name in ("max_pages", "max_urls", "max_depth", "max_parameters", "max_response_kb"):
        blocked = ((name == "max_parameters" and "parameter" in issues)
                   or (name in ("max_pages", "max_urls", "max_depth") and "crawl budget" in issues)
                   or (name == "max_response_kb" and ("size limit" in issues or "response exceeded" in issues)))
        if blocked:
            controls[name] = min(LIMITS[name][2], max(controls[name] + 1, controls[name] * 2))
    return controls

def _integer_option(value, field, minimum, maximum=None):
    """Accept JSON integers or integer form values without silently truncating."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f"'{field}' must be an integer")
    if isinstance(value, str) and not _re.fullmatch(r"[+-]?\d+", value.strip()):
        raise ValueError(f"'{field}' must be an integer")
    number = int(value)
    if number < minimum or (maximum is not None and number > maximum):
        bounds = f"{minimum}-{maximum}" if maximum is not None else f"at least {minimum}"
        raise ValueError(f"'{field}' must be {bounds}")
    return number


class _TimeZoneUnknown(ValueError):
    """A time zone that this machine has no data for."""


def _time_zone(name):
    """The time zone of an IANA name, or _TimeZoneUnknown. UTC needs no time zone data."""
    if name == "UTC":
        return timezone.utc
    try:
        return ZoneInfo(name)
    except Exception:  # not a string, not a zone (KeyError, ValueError), or a directory of the data (OSError)
        raise _TimeZoneUnknown(_TIME_ZONE_UNKNOWN) from None


def _refusal(error: ValueError, generic: str) -> str:
    """Fixed text for a refused configuration; the error's own text is never sent."""
    if isinstance(error, _TimeZoneUnknown):
        return _TIME_ZONE_UNKNOWN
    return _NMAP_OPTIONS_REFUSED if isinstance(error, _OptionsRefused) else generic


def _refusal_body(error: ValueError, generic: str, code: str) -> dict:
    """JSON body for a refused configuration. The refusals of Nmap options and of a time zone have codes of their own:
    the dashboard shows its own localized text for a code, and the generic one would hide what to change."""
    if isinstance(error, _TimeZoneUnknown):
        code = "unknown_time_zone"
    return {"error": _refusal(error, generic), "code": "nmap_options_refused" if isinstance(error, _OptionsRefused) else code}


def _profile_config(body, existing=None):
    """Apply the same profile rules when creating, editing, or scheduling."""
    defaults = {"mode": "normal", "speed": 3, "scan_type": None,
                "scan_technique": "", "ports": "", "version_intensity": None,
                "os_detection": False, "nmap_flags": "", "host_timeout": 240,
                "scan_ports": True, "scan_vulns": True, "skip_discovery": False, "scan_web": False, "web_options": {}}
    defaults["vulnerability_source"] = "auto"
    if not isinstance(body, dict) or (existing is not None and not isinstance(existing, dict)):
        raise ValueError("Profile configuration must be an object")
    config = dict(defaults)
    for source in (existing or {}, body):
        config.update({key: source[key] for key in defaults if key in source})
    _refuse_options(config["nmap_flags"])
    config["web_options"] = normalize_options(body.get("web_options", {}), (existing or {}).get("web_options", {}))
    if config["vulnerability_source"] not in ("auto", "online", "offline"):
        raise ValueError("'vulnerability_source' must be auto, online, or offline")
    if config["mode"] not in ("normal", "evade", "noise"):
        raise ValueError("'mode' must be 'normal', 'evade', or 'noise'")
    config["speed"] = _integer_option(config["speed"], "speed", 0, 5)
    config["host_timeout"] = _integer_option(config["host_timeout"], "host_timeout", 1)
    if config["scan_type"] is not None and not isinstance(config["scan_type"], str):
        raise ValueError("'scan_type' must be 'arp', 'ping', or null")
    config["scan_type"] = config["scan_type"] or None
    if config["scan_type"] not in (None, "arp", "ping"):
        raise ValueError("'scan_type' must be 'arp', 'ping', or null")
    for key in ("scan_ports", "scan_vulns", "skip_discovery", "os_detection", "scan_web"):
        if not isinstance(config[key], bool):
            raise ValueError(f"'{key}' must be a boolean")
    if config["scan_web"] and not any(config["web_options"]["checks"].values()):
        raise ValueError("Select at least one web check")
    if config["scan_web"] and not config["scan_ports"]:
        config.update(scan_vulns=False, skip_discovery=True)
    config["nmap_flags"] = ""
    for key in ("scan_technique", "ports"):
        if not isinstance(config[key], str):
            raise ValueError(f"'{key}' must be a string")
    if config["scan_technique"] not in _SCAN_TECHNIQUES:
        raise ValueError("'scan_technique' must be one of the techniques the dashboard offers")
    config["ports"] = _checked_ports(config["ports"])
    intensity = config["version_intensity"]
    config["version_intensity"] = None if intensity is None or intensity == "" else _integer_option(intensity, "version_intensity", 0, 9)
    return config


def _schedule_data(body, existing=None, profiles=None):
    """Validate the full merged record before changing a saved schedule, against `profiles` when they are not published yet."""
    if not isinstance(body, dict):
        raise ValueError("Schedule must be an object")
    for record in (existing or {}, body):  # a schedule uses its profile's settings and carries no Nmap options of its own
        if "nmap_flags" in record:
            _refuse_options(record["nmap_flags"])
    fields = ("name", "target", "profile_id", "enabled", "type", "interval_value",
              "interval_unit", "time_utc", "weekday", "timezone")
    result = {"name": "", "target": "", "profile_id": None, "enabled": True,
              "type": "interval", "interval_value": 24, "interval_unit": "hours",
              "time_utc": "00:00", "weekday": 0, "timezone": "UTC", **(existing or {})}
    result.update({key: body[key] for key in fields if key in body})
    if not isinstance(result["name"], str):
        raise ValueError("'name' must be a string")
    if not isinstance(result["target"], str):
        raise ValueError("'target' must be a string")
    result["target"] = result["target"].strip()
    profile_id = result.get("profile_id")
    profile = (_profiles if profiles is None else profiles).get(profile_id, {}) if isinstance(profile_id, str) else {}
    target_error = _validate_job_target(result["target"], profile.get("config", {}))
    if target_error:
        raise ValueError(target_error)
    if not isinstance(result["profile_id"], str) or not result["profile_id"]:
        raise ValueError("A profile is required for scheduled scans")
    if not isinstance(result["enabled"], bool):
        raise ValueError("'enabled' must be a boolean")
    if result["type"] not in ("interval", "daily", "weekly"):
        raise ValueError("'type' must be 'interval', 'daily', or 'weekly'")
    if result["interval_unit"] not in ("minutes", "hours", "days"):
        raise ValueError("'interval_unit' must be 'minutes', 'hours', or 'days'")
    result["interval_value"] = _integer_option(result["interval_value"], "interval_value", 1)
    result["weekday"] = _integer_option(result["weekday"], "weekday", 0, 6)
    if not isinstance(result["time_utc"], str) or not _re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", result["time_utc"]):
        raise ValueError("'time_utc' must be a valid HH:MM time")
    _time_zone(result["timezone"])
    return result


def _parse_interval_minutes(schedule: dict) -> Optional[int]:
    """
    Returns the interval in minutes based on schedule type.
    schedule types: 'interval', 'daily', 'weekly'
    """
    if not isinstance(schedule, dict):
        return None
    stype = schedule.get("type", "interval")
    if stype == "interval":
        unit  = schedule.get("interval_unit", "hours")
        try:
            value = _integer_option(schedule.get("interval_value", 1), "interval_value", 1)
        except ValueError:
            return None
        if unit == "minutes":
            return value
        if unit == "hours":
            return value * 60
        if unit == "days":
            return value * 1440
    elif stype == "daily":
        return 1440   # checked daily; time matching done separately
    elif stype == "weekly":
        return 10080
    return None


# A daily or weekly slot that was missed (a restart, a suspend, a slow tick) still runs for this long.
_SCHEDULE_CATCH_UP = timedelta(hours=1)


def _parse_utc(value):
    """An ISO timestamp as an aware UTC datetime, or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):  # the converted time is outside what datetime can hold
        return None


def _counted_from(schedule: dict, last):
    """The latest of the last run and of when the schedule was created, enabled again or retimed; None without any."""
    marks = (last, _parse_utc(schedule.get("created_at")), _parse_utc(schedule.get("armed_at")))
    return max((mark for mark in marks if mark is not None), default=None)


def _slot_due(schedule: dict, last, slot, now) -> bool:
    """Whether the daily or weekly slot at or before now still has to run: once, within the catch-up
    window, and never for a slot that passed before the schedule was created, enabled again or retimed."""
    if now - slot > _SCHEDULE_CATCH_UP:
        return False
    since = _counted_from(schedule, last)
    return since is None or since < slot


def _should_fire(schedule: dict) -> bool:
    """Check whether a schedule should fire right now."""
    if not isinstance(schedule, dict) or schedule.get("enabled", True) is not True:
        return False

    now = datetime.now(timezone.utc)
    sid = schedule.get("id")
    if not isinstance(sid, str) or not sid:
        return False

    with _schedule_last_run_lock:
        last = _schedule_last_run.get(sid)
    if last is not None:
        if not isinstance(last, datetime):
            return False
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)

    stype = schedule.get("type", "interval")

    if stype == "interval":
        minutes = _parse_interval_minutes(schedule)
        if minutes is None:
            return False
        since = _counted_from(schedule, last)
        return since is None or (now - since).total_seconds() >= minutes * 60

    elif stype in ("daily", "weekly"):
        # Fire once per day, or once per week on the weekday (0=Mon), at the time of the schedule's time zone
        try:
            fh, fm = (int(x) for x in schedule.get("time_utc", "00:00").split(":"))  # "HH:MM"
            fire_day = _integer_option(schedule.get("weekday", 0), "weekday", 0, 6) if stype == "weekly" else None
            local = now.astimezone(_time_zone(schedule.get("timezone", "UTC")))
            slot = local.replace(hour=fh, minute=fm, second=0, microsecond=0, fold=0)
            if fire_day is not None:
                slot -= timedelta(days=(local.weekday() - fire_day) % 7)
            # The days are counted on the local calendar and the moments compared in UTC, so the change to or from
            # daylight saving time neither moves the slot nor runs it twice.
            due = slot.astimezone(timezone.utc)
            if due > now:
                due = (slot - timedelta(days=1 if fire_day is None else 7)).astimezone(timezone.utc)
        except Exception:
            return False
        return _slot_due(schedule, last, due, now)

    return False


def _scheduler_note(level: str, message: str, **fields) -> None:
    _broadcast({"scan_id": "", "level": level, "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"), "msg": _log_text(message), **fields})


def _previous_run_active(schedule: dict) -> bool:
    """Whether this schedule's last scan is still running or stopping; the skip is logged once per overlap."""
    sid = schedule["id"]
    previous = _get_scan(_schedule_jobs.get(sid, ""))
    if previous is None or previous.status not in ("running", "stopping"):
        _schedule_overlap_logged.discard(sid)
        return False
    if sid not in _schedule_overlap_logged:
        _schedule_overlap_logged.add(sid)
        _scheduler_note("warning", N_("[*] Scheduled scan skipped ({name}): "
                        "its previous scan is still running; it starts when that one ends (a daily or weekly "
                        "schedule only within an hour of its time, otherwise at its next time).").format(name=schedule.get("name") or sid[:8]))
    return True


def _skip_scheduled_run(schedule: dict, reason: str) -> None:
    """Skip a due run and wait for the next interval or slot, so the skip is logged once rather than every minute."""
    with _schedule_last_run_lock:
        _schedule_last_run[schedule["id"]] = datetime.now(timezone.utc)
    _scheduler_note("warning", N_("[*] Scheduled scan skipped ({name}): {reason}").format(
        name=schedule.get("name") or schedule["id"][:8], reason=reason))


def _log_schedule_disabled(schedule: dict, cause: str) -> None:
    """The dashboard log lives in memory; leave a trace for an operator reading the journal. Fixed text and the id."""
    logging.warning("Scheduled scan disabled after %s (schedule %r)", cause, str(schedule.get("id", ""))[:40])


def _disable_invalid_schedule(schedule: dict, error: ValueError) -> None:
    """Validation fails the same way until the schedule or its profile is edited, so stop retrying each minute."""
    with _schedules_lock:
        stored = _schedules.get(schedule["id"])
        if stored != schedule:  # edited since the snapshot; the edit was validated by the API
            return
        stored["enabled"] = False
    _save_schedules()
    refused = isinstance(error, _OptionsRefused)
    _log_schedule_disabled(schedule, "stored Nmap options" if refused else "a validation failure")
    reason = N_("the schedule or its profile holds Nmap options, which the dashboard no longer accepts") if refused else error
    _scheduler_note("error", N_("[!] Scheduled scan disabled ({name}): {reason}. "
                    "Edit the schedule or its profile and enable it again.").format(
                        name=schedule.get("name") or schedule["id"][:8], reason=reason), event="schedule_disabled")


def _scheduler_update_hold() -> bool:
    """Whether scheduled scans wait for an update this minute; each hold is logged once, not every minute."""
    global _update_hold_logged
    hold = _update_hold()
    if hold and hold[0] != _update_hold_logged:
        _scheduler_note("warning", N_("[*] Scheduled scans are postponed: {reason} An interval schedule runs "
                        "afterwards; a daily or weekly one only within an hour of its time, otherwise at its next time.").format(reason=hold[1]))
    _update_hold_logged = hold[0] if hold else None
    return bool(hold)


def _scheduler_loop() -> None:
    """Background thread: checks schedules every 60 seconds."""
    while True:
        time.sleep(60)
        try:
            with _schedules_lock:
                all_schedules = [dict(value) if isinstance(value, dict) else value
                                 for value in _schedules.values()]
        except Exception as exc:
            logging.error("Could not read scheduled scans (%s)", type(exc).__name__)
            continue

        try:
            _refresh_database_if_due()
        except Exception as exc:
            logging.error("Could not check whether the vulnerability database needs an update (%s)", type(exc).__name__)
        try:
            hold = _scheduler_update_hold()
        except Exception as exc:
            logging.error("Could not check whether an update holds scheduled scans (%s)", type(exc).__name__)
            hold = True
        for schedule in all_schedules:
            launched = False
            try:
                if not _should_fire(schedule):
                    continue
                if hold:
                    continue  # still due, so it runs once the update is finished or the dashboard restarted
                if _previous_run_active(schedule):
                    continue
                # Keep the profile and schedule stable until launch. Deleting,
                # disabling, or editing either cannot start the stale snapshot.
                with _profiles_lock:
                    try:  # only a validation failure disables the schedule, not a ValueError from launching
                        checked = _schedule_data(schedule)
                        profile = _profiles.get(checked["profile_id"])
                        if not isinstance(profile, dict):
                            raise ValueError("Linked profile no longer exists")
                        config = _profile_config({}, profile.get("config", {}))
                        config["target"] = checked["target"]
                        config["nmap_flags"] = _build_nmap_flags(config)
                    except ValueError as exc:
                        _disable_invalid_schedule(schedule, exc)
                        continue
                    if config["scan_web"] and (_offline_enabled() or config["vulnerability_source"] == "offline"):
                        # A manual start is refused with 409 here; a scheduled one must not become a
                        # "completed" scan that skipped all of its work.
                        _skip_scheduled_run(schedule, N_("web checks are disabled in offline mode."))
                        continue
                    if (
                        config["scan_vulns"]
                        and (_offline_enabled() or config["vulnerability_source"] == "offline")
                        and not database_status(_VULNERABILITY_DB)["ready"]
                    ):
                        _skip_scheduled_run(schedule, N_("the offline vulnerability database is not ready."))
                        continue
                    with _schedules_lock:
                        if _schedules.get(schedule["id"]) != schedule:
                            continue
                        i18n.use(schedule.get("language"))
                        try:
                            job = _launch_scan(config)
                        except _UpdateHeld:
                            continue  # still due: an update started since the check above
                        launched = True
                        _schedule_jobs[schedule["id"]] = job.id
                        now = datetime.now(timezone.utc)
                        with _schedule_last_run_lock:
                            _schedule_last_run[schedule["id"]] = now
                        _schedules[schedule["id"]]["last_run"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")

                _log(job, N_("[*] Scheduled scan fired: {name} → {target}").format(
                    name=schedule.get("name", schedule["id"][:8]), target=redact_target(config["target"])), event="schedule_fired")
                _save_schedules()
            except Exception as exc:
                # Fixed text and the class: the text of an exception can quote a path, a host or a URL.
                error = type(exc).__name__
                label = schedule.get("name") or schedule.get("id", "unknown") if isinstance(schedule, dict) else "unknown"
                if launched:
                    logging.error("Scheduled scan started, but saving the schedule failed (%s)", error)
                    message = N_("[!] Scheduled scan started ({name}), but saving the schedule failed ({error_type}).")
                else:
                    logging.error("Scheduled scan failed (%s)", error)
                    message = N_("[!] Scheduled scan skipped ({name}): unexpected error ({error_type}).")
                _scheduler_note("error", message.format(name=label, error_type=error))


# ── Flask application ─────────────────────────────────────────────────────────

def _build_app(static_dir: Path, *, account_path=None, bind_host="") -> "Flask":
    app = Flask(__name__, static_folder=str(static_dir), static_url_path="")
    app.config["MAX_CONTENT_LENGTH"] = _MAX_REQUEST_BYTES  # a larger body is answered 413 before it is parsed
    auth = install_auth(app, static_dir, account_path or _DATA_DIR / ACCOUNT_FILE, bind_host)

    @app.before_request
    def use_dashboard_language():
        i18n.use(request.headers.get("X-App-Language"))

    @app.before_request
    def require_json_object():
        if request.method in ("POST", "PUT"):
            body = request.get_json(silent=True)
            if body is not None and not isinstance(body, dict):
                return jsonify({"error": "JSON body must be an object", "code": "invalid_json_body"}), 400

    # ── Static ──

    @app.route("/")
    def index():
        return send_from_directory(str(static_dir), "index.html")

    @app.route("/favicon.ico")
    def favicon():
        return send_from_directory(str(static_dir), "favicon.ico", mimetype="image/vnd.microsoft.icon")

    @app.route("/api/version")
    def api_version():
        return jsonify({"version": __version__})

    # ── Scans ──

    @app.route("/api/scans")
    def api_scans():
        return jsonify([{**j.to_dict(), "waiting": j.waiting_targets()} for j in _all_scans()])

    @app.route("/api/scans/<scan_id>")
    def api_scan_detail(scan_id):
        job = _get_scan(scan_id)
        if not job:
            return jsonify({"error": "Scan not found", "code": "scan_not_found"}), 404
        return jsonify(job.to_dict())

    @app.route("/api/scans/<scan_id>/hosts")
    def api_scan_hosts(scan_id):
        """The hosts as this scan saw them; /api/hosts keeps only the latest observation of each host."""
        job = _get_scan(scan_id)
        if not job:
            return jsonify({"error": "Scan not found", "code": "scan_not_found"}), 404
        return jsonify([{"lookup_status": "not_run", **host} for host in job.hosts_list()])

    @app.route("/api/scans/<scan_id>/download")
    def api_scan_download(scan_id):
        job = _get_scan(scan_id)
        if not job:
            return jsonify({"error": "Scan not found", "code": "scan_not_found"}), 404
        return Response(
            json.dumps(job.to_full_dict(), indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=autopwn_scan_{scan_id[:8]}.json"}
        )

    @app.route("/api/scans/<scan_id>/resume", methods=["POST"])
    def api_scan_resume(scan_id):
        job = _get_scan(scan_id)
        if not job:
            return jsonify({"error": "Scan not found", "code": "scan_not_found"}), 404
        body = request.get_json(silent=True) or {}
        if set(body) - {"web_options"}:
            return jsonify({"error": "Only web limits and speed may be changed when resuming.", "code": "resume_fields_restricted"}), 400
        # Reserve the existing job before launching to prevent double resumes.
        with _mode_lock, job._lock:
            hold = _update_hold()
            if hold:
                return jsonify({"error": hold[1], "code": hold[0]}), 409
            if job.status not in ("partial", "stopped", "error"):
                return jsonify({"error": "Only incomplete or stopped scans can be resumed.", "code": "resume_invalid_status"}), 409
            if job.config.get("scan_web") and (_offline_enabled() or job.config.get("vulnerability_source") == "offline"):
                return jsonify({"error": "Web checks are disabled in offline mode.", "code": "web_checks_offline"}), 409
            if job.config.get("scan_vulns") and (_offline_enabled() or job.config.get("vulnerability_source") == "offline") and not database_status(_VULNERABILITY_DB)["ready"]:
                return jsonify({"error": "Offline database unavailable.", "code": "offline_db_unavailable"}), 409
            try:
                controls = normalize_options(body.get("web_options", {}), _resume_web_options(job))
                original_checks = normalize_options(job.config.get("web_options"))["checks"]
            except ValueError:
                return jsonify({"error": "Invalid web scan configuration", "code": "invalid_web_config"}), 400
            if controls["checks"] != original_checks:
                return jsonify({"error": "Keep the original check selection when resuming; start a new scan to change it.", "code": "resume_checks_changed"}), 400
            job.config["web_options"] = controls
            job.language = i18n.current()
            job.resume_count += 1
            job._stop_flag.clear()
            job.status = "running"
            job.finished_at = ""
            job.error = ""
            for host in job._hosts.values():
                if host.get("scan_status") in ("stopped", "error"):
                    host["scan_status"] = "scanning"
            job._progress.update(phase="preparing", detail="Resuming unfinished work", percent=None,
                                 completed=None, total=None, targets_completed=0)
            job._progress["revision"] += 1
            try:
                threading.Thread(target=_run_scan, args=(job,), daemon=True).start()
            except Exception as exc:
                job.mark_error(f"Could not restart scan worker ({type(exc).__name__})")
                logging.error("Could not restart scan worker (%s)", type(exc).__name__)
                raise
        job._publish_progress()
        return jsonify({"ok": True, "scan_id": job.id, "resume_count": job.resume_count})

    @app.route("/api/scan/start", methods=["POST"])
    def api_scan_start():
        body   = request.get_json(force=True, silent=True) or {}
        if not isinstance(body, dict):
            return jsonify({"error": "Scan configuration must be an object", "code": "invalid_scan_config_type"}), 400
        target = body.get("target", "")

        try:
            config = _profile_config(body)
        except ValueError as error:
            return jsonify(_refusal_body(error, "Invalid scan configuration", "invalid_scan_config")), 400
        target_err = _validate_job_target(target, config)
        if target_err:
            return jsonify({"error": target_err, "code": "invalid_target"}), 400
        target = target.strip()
        api_key = body.get("api_key", "")
        if api_key is not None and not isinstance(api_key, str):
            return jsonify({"error": "api_key must be a string", "code": "invalid_api_key_type"}), 400
        config.update(target=target, api_key=api_key,
                      nmap_flags=_build_nmap_flags(config))
        if _offline_enabled():
            config["vulnerability_source"] = "offline"
        if config["scan_web"] and config["vulnerability_source"] == "offline":
            return jsonify({"error": "Web checks are disabled in offline mode.", "code": "web_checks_offline"}), 409
        if config["scan_vulns"] and config["vulnerability_source"] == "offline" and not database_status(_VULNERABILITY_DB)["ready"]:
            return jsonify({"error": "Offline database unavailable. Download it in Settings while connected, "
                            "or copy vulnerabilities.sqlite3 from a connected system.",
                            "code": "offline_db_unavailable"}), 409
        try:
            job = _launch_scan(config)
        except _UpdateHeld as held:
            return jsonify({"error": held.args[1], "code": held.args[0]}), 409
        return jsonify({"ok": True, "scan_id": job.id, "message": f"Scan started for {redact_target(target)}", "code": "scan_started", "target": redact_target(target)})

    @app.route("/api/web/catalog")
    def api_web_catalog():
        from autopwn_suite.web.options import LIMITS
        return jsonify({"checks": WEB_CHECKS, "defaults": normalize_options(), "limits": LIMITS,
                        "offline": _offline_enabled()})

    @app.route("/api/web/findings")
    def api_web_findings():
        return jsonify([row for job in _all_scans() for row in job.web_findings()])

    @app.route("/api/web/findings/<scan_id>/<finding_id>")
    def api_web_finding(scan_id, finding_id):
        job = _get_scan(scan_id)
        result = job.web_finding(finding_id) if job else None
        if not result:
            return jsonify({"error": "Web finding not found", "code": "web_finding_not_found"}), 404
        return jsonify(result)

    @app.route("/api/web/findings/<scan_id>/<finding_id>/poc")
    def api_web_poc(scan_id, finding_id):
        from autopwn_suite.web.poc import browser_poc, build_plan, curl_poc, python_poc
        job = _get_scan(scan_id)
        result = job.web_finding(finding_id) if job else None
        if not result:
            return jsonify({"error": "Web finding not found", "code": "web_finding_not_found"}), 404
        form = request.args.get("format", "python")
        formats = {"python": (python_poc, "py"), "curl": (curl_poc, "sh"), "html": (browser_poc, "html"),
                   "json": (lambda row: json.dumps(build_plan(row), indent=2), "json")}
        if form not in formats:
            return jsonify({"error": "Unknown PoC format", "code": "unknown_poc_format"}), 400
        generate, extension = formats[form]
        code = generate(result)
        if code is None:
            return jsonify({"error": "Browser PoCs are available for XSS and CORS findings.", "code": "poc_unsupported_type"}), 400
        safe_id = _re.sub(r"[^A-Za-z0-9_-]", "", finding_id)[:40]
        response = Response(code, mimetype="application/octet-stream")
        response.headers["Content-Disposition"] = f'attachment; filename="autopwn-poc-{safe_id}.{extension}"'
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.route("/api/web/findings/<scan_id>/<finding_id>/verify", methods=["POST"])
    def api_web_verify(scan_id, finding_id):
        global _web_verifications_running
        from autopwn_suite.web.poc import build_plan
        from autopwn_suite.web.poc_runtime import validate_plan, verify_plan
        job = _get_scan(scan_id)
        result = job.web_finding(finding_id) if job else None
        if not result:
            return jsonify({"error": "Web finding not found", "code": "web_finding_not_found"}), 404
        body = request.get_json(silent=True)
        if body is None:
            body = {}
        if not isinstance(body, dict) or body:
            return jsonify({"error": "Verification uses the stored request plan; custom requests are not accepted.", "code": "verification_no_custom_body"}), 400
        plan = build_plan(result)
        try:
            validate_plan(plan)
        except (ValueError, KeyError):
            return jsonify({"error": "This finding needs local inputs or cannot be replayed automatically. Download its PoC to review.", "code": "verification_unsupported"}), 409
        with _mode_lock:
            hold = _update_hold()
            if hold:
                return jsonify({"error": hold[1], "code": hold[0]}), 409
            if _notifications_offline(job):
                return jsonify({"error": "Verification is disabled in offline mode.", "code": "verification_offline"}), 409
            with job._lock:
                if job._web_findings[finding_id].get("verification", {}).get("status") == "running":
                    return jsonify({"error": "Verification is already running.", "code": "verification_already_running"}), 409
                if _web_verifications_running >= 4:
                    return jsonify({"error": "Four verifications are already running. Wait for one to finish.", "code": "verification_limit_reached"}), 409
                _web_verifications_running += 1
                job.set_web_verification(finding_id, {"status": "running", "summary": "Replaying recorded evidence"})
            def run():
                global _web_verifications_running
                try:
                    verified = verify_plan(plan)
                    job.set_web_verification(finding_id, verified)
                except Exception as exc:
                    logging.error("Web evidence verification failed (%s)", type(exc).__name__)
                    job.set_web_verification(finding_id, {"status": "inconclusive", "summary": "Verification failed; see server logs."})
                finally:
                    with _mode_lock:
                        _web_verifications_running -= 1
            try:
                threading.Thread(target=run, daemon=True).start()
            except Exception:
                _web_verifications_running -= 1
                job.set_web_verification(finding_id, {"status": "inconclusive", "summary": "Could not start verification."})
                return jsonify({"error": "Could not start verification.", "code": "verification_start_failed"}), 500
        return jsonify({"ok": True, "status": "running"}), 202

    @app.route("/api/scan/stop", methods=["POST"])
    def api_scan_stop():
        body    = request.get_json(force=True, silent=True)
        if body is not None and not isinstance(body, dict):
            # force=True parses a body whatever its content type, so the before_request check
            # (which only sees application/json) does not cover this route.
            return jsonify({"error": "JSON body must be an object", "code": "invalid_json_body"}), 400
        scan_id = (body or {}).get("scan_id", "")
        if not isinstance(scan_id, str):
            return jsonify({"error": "scan_id must be a string", "code": "invalid_scan_id_type"}), 400
        scan_id = scan_id.strip()
        job     = _get_scan(scan_id)
        if not job:
            return jsonify({"error": "Scan not found", "code": "scan_not_found"}), 404
        if job.status not in ("running", "stopping"):
            return jsonify({"ok": False, "message": "Scan is not running", "code": "scan_not_running"}), 400
        job.request_stop()
        return jsonify({"ok": True})

    # ── Local vulnerability database (updated on request, and automatically once a day old; see _refresh_database_if_due) ──

    @app.route("/api/vulnerability-database")
    def api_vulnerability_database():
        status = database_status(_VULNERABILITY_DB)
        with _database_update_lock:
            status["update"] = dict(_database_update)
        status["offline_only"] = _offline_enabled()
        status["offline_locked"] = _OFFLINE_ONLY
        status["auto_update"] = _get_setting("vulnerability_db_auto_update") is not False
        return jsonify(status)

    @app.route("/api/vulnerability-database/update", methods=["POST"])
    def api_update_vulnerability_database():
        refused = _start_database_update()
        if refused == "db_update_offline":
            message = ("Restart without --offline to download updates." if _OFFLINE_ONLY
                       else "Turn off Offline mode in Settings to download updates.")
            return jsonify({"error": "This server is in offline mode. " + message, "code": refused}), 409
        if refused == "db_update_already_running":
            return jsonify({"error": "A database update is already running.", "code": refused}), 409
        if refused:
            return jsonify({"error": "Could not start database update.", "code": refused}), 500
        return jsonify({"ok": True}), 202

    @app.route("/api/vulnerability-database/download")
    def api_download_vulnerability_database():
        if not database_status(_VULNERABILITY_DB)["ready"]:
            return jsonify({"error": "Download the vulnerability database first.", "code": "offline_db_missing"}), 409
        path = database_path(_VULNERABILITY_DB)
        return send_from_directory(path.parent, path.name, as_attachment=True,
                                   download_name="vulnerabilities.sqlite3")

    # ── Self-update ──

    @app.route("/api/update")
    def api_app_update():
        return jsonify(_app_update_snapshot())

    @app.route("/api/update/check", methods=["POST"])
    def api_app_update_check():
        try:
            channel, automatic = _requested_update(automatic_allowed=True)
        except ValueError:
            return jsonify({"error": "channel must be 'release' or 'commit'; automatic must be a boolean.", "code": "invalid_update_channel"}), 400
        if automatic and _get_setting("update_auto_check") is False:
            return jsonify({"error": "Automatic update checks are turned off in Settings.", "code": "update_auto_check_off"}), 409
        if automatic and not _auto_check_due():
            return jsonify({"error": "The last update check is less than 6 hours old.", "code": "update_not_due"}), 409
        refusal = _claim_app_update("check", automatic=automatic)
        if refusal:
            return refusal
        status, code, error = None, None, None
        try:
            channel = update_checker.resolve_update_channel(channel)
            status = asdict(update_checker.check_for_updates(__version__, channel=channel, branch=_UPDATE_BRANCH))
        except update_checker.UpdateCheckError as exc:
            code, error = _app_update_error(exc, "Could not check for updates.")
        finally:
            # A failed check counts too: the page waits for the next interval instead of asking again at once.
            with _app_update_lock:
                _app_update.update(running=None, checked_at=datetime.now(timezone.utc).isoformat(),
                                   status=status, error=error, error_code=code)
        return jsonify(_app_update_snapshot())

    @app.route("/api/update/apply", methods=["POST"])
    def api_app_update_apply():
        try:
            channel, _automatic = _requested_update()
        except ValueError:
            return jsonify({"error": "channel must be 'release' or 'commit'; automatic must be a boolean.", "code": "invalid_update_channel"}), 400
        if update_checker.install_method() in update_checker.PACKAGE_MANAGERS and _as_root():
            return jsonify({"error": _APP_UPDATE_ERRORS["update_needs_cli"], "code": "update_needs_cli"}), 409
        refusal = _claim_app_update("apply")
        if refusal:
            return refusal
        try:
            channel = update_checker.resolve_update_channel(channel)
            result = update_checker.apply_update(channel=channel, branch=_UPDATE_BRANCH)
        except update_checker.UpdateCheckError as exc:
            code, error = _app_update_error(exc, "Could not apply the update.")
            return jsonify({"error": error, "code": code}), 409
        finally:
            with _app_update_lock:
                _app_update["running"] = None
        logging.info("Self-update (%s): %s -> %s (%s)", result.mode, result.previous, result.new, result.ref)
        with _app_update_lock:
            _app_update["result"] = {**asdict(result), "changed": result.changed}
        return jsonify(_app_update_snapshot())

    # ── Hosts / log / events ──

    @app.route("/api/hosts")
    def api_hosts():
        observations = {}
        attempts = {}
        for job in _all_scans():
            for key, ip, timestamp, actual, state in job.host_observations():
                when = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
                previous = attempts.get(ip)
                if previous is None or when >= previous[0]:
                    attempts[ip] = (when, job, key, state)
                if actual:
                    previous = observations.get(ip)
                    if previous is None or when >= previous[0]:
                        observations[ip] = (when, job, key, state)
        latest = []
        for ip, attempt in attempts.items():
            observed = observations.get(ip)
            _when, job, key, state = observed or attempt
            host = job.host_copy(key)  # the only copy per address: a host can have hundreds of CVEs
            host.setdefault("lookup_status", "not_run")
            if observed and attempt[0] >= observed[0] and attempt[3]["scan_id"] != state["scan_id"]:
                host["latest_attempt"] = attempt[3]
            latest.append(host)
        return jsonify(latest)

    @app.route("/api/log")
    def api_log():
        with _log_history_lock:
            entries = list(_log_history)
        return jsonify([_log_entry(entry, i18n.current()) for entry in entries])

    @app.route("/api/events")
    def api_events():
        stream_headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
        if request.method == "HEAD":
            # Nothing iterates a HEAD response, so its generator never runs its cleanup; a subscriber
            # added below would stay registered, and queue every event, for the life of the process.
            return Response(mimetype="text/event-stream", headers=stream_headers)
        session_token = request.cookies.get(COOKIE)
        # EventSource cannot send the X-App-Language header.
        language = request.args.get("lang") or i18n.current()
        # Without a resume point only later entries are sent: the page reads the history from /api/log, and
        # replaying it here would show every line twice. A page that reconnects (the browser sends
        # Last-Event-ID) or connects after /api/log (?after=<id of its last entry>) gets what it missed.
        resume = _resume_point(request.headers.get("Last-Event-ID"), request.args.get("after"))
        def generate():
            client_q = queue.Queue(maxsize=_MAX_LOG_HISTORY)
            # _broadcast numbers and queues an entry under this lock, so each entry reaches the stream once:
            # in the replay if it was logged before this point, in the queue if after. Subscribing here, not
            # in the view, also means a HEAD request (never iterated) cannot leave a subscriber behind.
            with _log_history_lock:
                missed = []
                if resume is not None:
                    # An id this process never issued comes from before a restart; send what it holds.
                    after = 0 if resume > _log_seq else resume
                    missed = [entry for entry in _log_history if entry["id"] > after]
                with _sse_subscribers_lock:
                    _sse_subscribers.append(client_q)
            try:
                for entry in missed:
                    if not auth.stream_valid(session_token):
                        return
                    yield _sse_frame(entry, language)
                while True:
                    if not auth.stream_valid(session_token):
                        return
                    try:
                        entry = client_q.get(timeout=1)
                        if not auth.stream_valid(session_token):
                            return
                        yield _sse_frame(entry, language)
                    except queue.Empty:
                        if not auth.stream_valid(session_token):
                            return
                        yield ": ping\n\n"
            finally:
                with _sse_subscribers_lock:
                    _sse_subscribers.remove(client_q)
        return Response(generate(), mimetype="text/event-stream", headers=stream_headers)

    # ── Settings ──

    @app.route("/api/settings", methods=["GET"])
    def api_settings_get():
        with _settings_lock:
            # Return a copy with the password and the signing secret masked for display
            data = json.loads(json.dumps(_settings))
        for section, field in (("email", "password"), ("webhook", "secret")):
            if data.get(section, {}).get(field):
                data[section][field] = "••••••••"
        for key in ("auth", "account", "username", "password", "password_hash", "revision", "session_secret"):
            data.pop(key, None)
        return jsonify(data)

    @app.route("/api/settings", methods=["PUT"])
    def api_settings_put():
        global _settings
        raw_body = request.get_data(cache=True)
        if raw_body.strip():
            try:
                body = json.loads(raw_body)
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                body = None
        else:
            body = {}
        if not isinstance(body, dict):
            return jsonify({"error": "Settings must be an object", "code": "invalid_settings_type"}), 400
        if set(body) & {"auth", "account", "username", "password", "password_hash", "revision", "session_secret"}:
            return jsonify({"error": "Use the account settings to change dashboard credentials.", "code": "settings_account_fields_forbidden"}), 400
        body, problems = _checked_settings(body)
        if problems:  # an unknown key or a wrong type refuses the whole save; nothing is stored
            return jsonify({"error": _SETTINGS_ERRORS[problems[0]], "code": problems[0]}), 400
        with _mode_lock:
            if body.get("offline_mode") is True and not _offline_enabled():
                if _web_verifications_running:
                    return jsonify({"error": "Wait for active web verifications to finish before enabling offline mode.", "code": "offline_blocked_verifications"}), 409
                if _notification_operations:
                    return jsonify({"error": "Wait for active notifications to finish before enabling offline mode.", "code": "offline_blocked_notifications"}), 409
                with _database_update_lock:
                    if _database_update["running"]:
                        return jsonify({"error": "Wait for the database update to finish before enabling offline mode.", "code": "offline_blocked_db_update"}), 409
                with _app_update_lock:
                    if _app_update["running"]:
                        return jsonify({"error": "Wait for the update check or update to finish before enabling offline mode.", "code": "offline_blocked_app_update"}), 409
                if any(job.status in ("running", "stopping") and job.config.get("vulnerability_source") != "offline"
                       for job in _all_scans()):
                    return jsonify({"error": "Stop or finish active online scans before enabling offline mode.", "code": "offline_blocked_scans"}), 409
            with _settings_lock:
                # Persist before publishing the new setting to running requests. Publish a new dictionary:
                # readers walk the one they took after releasing the lock, so it must never change.
                for section, field in (("email", "password"), ("webhook", "secret")):
                    if body.get(section, {}).get(field) == "••••••••":
                        body[section][field] = _settings.get(section, {}).get(field, "")
                updated = _deep_merge(_settings, body)
                _write_json(_SETTINGS_FILE, updated)
                _settings = updated
        return jsonify({"ok": True})

    @app.route("/api/settings/test_email", methods=["POST"])
    @_online_notification_route
    def api_test_email():
        """Send a test email using current settings."""
        if _offline_enabled():
            return jsonify({"error": "Notifications are disabled in offline mode.", "code": "notifications_offline"}), 409
        cfg = _get_setting("email")
        if not cfg or not cfg.get("enabled"):
            return jsonify({"error": "Email notifications are disabled", "code": "email_notifications_disabled"}), 400
        try:
            msg = MIMEMultipart()
            msg["From"]    = cfg.get("from_addr") or cfg.get("username", "")
            msg["To"]      = cfg["to_addr"]
            msg["Subject"] = "[AutoPWN] Test notification"
            msg.attach(MIMEText("AutoPWN Suite email notifications are working.", "plain"))
            with _smtp_connection(cfg) as srv:
                srv.sendmail(msg["From"], [cfg["to_addr"]], msg.as_string())
            return jsonify({"ok": True})
        except Exception as error:
            logging.error("Failed to send test email: %s", delivery_error_summary(error))
            return jsonify({"error": "Failed to send test email", "code": "test_email_failed"}), 500

    @app.route("/api/settings/test_webhook", methods=["POST"])
    @_online_notification_route
    def api_test_webhook():
        """Send a test webhook ping."""
        if _offline_enabled():
            return jsonify({"error": "Notifications are disabled in offline mode.", "code": "notifications_offline"}), 409
        cfg = _get_setting("webhook")
        if not cfg or not cfg.get("enabled") or not cfg.get("url"):
            return jsonify({"error": "Webhook is disabled or URL not set", "code": "webhook_not_configured"}), 400
        if not REQUESTS_AVAILABLE:
            return jsonify({"error": "requests library not installed", "code": "requests_not_installed"}), 500
        try:
            message = "AutoPWN Suite webhook test"
            r = _post_webhook(cfg, {
                "event": "test", "message": message,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }, [message])
            return jsonify({"ok": True, "status_code": r.status_code})
        except Exception as error:
            logging.error("Failed to send test webhook: %s", delivery_error_summary(error))
            return jsonify({"error": "Failed to send test webhook", "code": "test_webhook_failed"}), 500

    # ── Profiles ──

    @app.route("/api/profiles", methods=["GET"])
    def api_profiles_get():
        with _profiles_lock:
            return jsonify(list(_profiles.values()))

    @app.route("/api/profiles", methods=["POST"])
    def api_profiles_post():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "Profile must be an object", "code": "invalid_profile_type"}), 400
        name = body.get("name", "")
        if not isinstance(name, str) or not name.strip():
            return jsonify({"error": "'name' is required", "code": "name_required"}), 400
        description = body.get("description", "")
        if not isinstance(description, str):
            return jsonify({"error": "'description' must be a string", "code": "invalid_description_type"}), 400
        try:
            config = _profile_config(body)
        except ValueError as error:
            return jsonify(_refusal_body(error, "Invalid scan configuration", "invalid_scan_config")), 400
        pid = str(uuid.uuid4())
        profile = {
            "id":         pid,
            "name":       name.strip(),
            "description":description,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "config": config,
        }
        with _profiles_lock:
            _store_profiles({**_profiles, pid: profile})
        return jsonify(profile), 201

    @app.route("/api/profiles/<pid>", methods=["PUT"])
    def api_profiles_put(pid):
        body = request.get_json(force=True, silent=True)
        with _profiles_lock:
            if pid not in _profiles:
                return jsonify({"error": "Profile not found", "code": "profile_not_found"}), 404
            if not isinstance(body, dict):
                return jsonify({"error": "Profile must be an object", "code": "invalid_profile_type"}), 400
            p = dict(_profiles[pid])
            if "name" in body:
                if not isinstance(body["name"], str) or not body["name"].strip():
                    return jsonify({"error": "'name' is required", "code": "name_required"}), 400
                p["name"] = body["name"].strip()
            if "description" in body:
                if not isinstance(body["description"], str):
                    return jsonify({"error": "'description' must be a string", "code": "invalid_description_type"}), 400
                p["description"] = body["description"]
            stored = p.get("config", {})
            dropped = isinstance(stored, dict) and _holds_options(stored)
            if isinstance(stored, dict):  # saving replaces what an earlier release stored as Nmap options
                stored = {key: value for key, value in stored.items() if key != "nmap_flags"}
            try:
                p["config"] = _profile_config(body, stored)
            except ValueError as error:
                return jsonify(_refusal_body(error, "Invalid scan configuration", "invalid_scan_config")), 400
            profiles = {**_profiles, pid: p}
            # A schedule that no longer validates against the edited profile (a CIDR target on a
            # web-only profile, say) would fail every minute; turn it off now, as a delete does. So is
            # every schedule of a profile that lost stored Nmap options: it would run without them.
            cause = "a profile edit that removed its stored Nmap options" if dropped else "a profile edit"
            disabled = {}
            with _schedules_lock:
                for sid, schedule in _schedules.items():
                    if not (isinstance(schedule, dict) and schedule.get("profile_id") == pid and schedule.get("enabled") is True):
                        continue
                    if not dropped:
                        try:
                            _schedule_data(schedule, profiles=profiles)
                            continue
                        except ValueError:
                            pass
                    disabled[sid] = {**schedule, "enabled": False}
                if disabled:
                    _store_profiles_and_schedules(profiles, {**_schedules, **disabled})
                else:
                    _store_profiles(profiles)
        if disabled:
            for schedule in disabled.values():
                _log_schedule_disabled(schedule, cause)
            names = ", ".join(str(schedule.get("name") or str(schedule.get("id", ""))[:8]) for schedule in disabled.values())
            note = (N_("[*] Disabled after a profile edit that removed its stored Nmap options: {names}. "
                       "Check the profile's settings, then enable the schedule again.") if dropped
                    else N_("[*] Disabled after a profile edit: {names}. Edit the schedule and enable it again."))
            _scheduler_note("warning", note.format(names=names))
        return jsonify(p)

    @app.route("/api/profiles/<pid>", methods=["DELETE"])
    def api_profiles_delete(pid):
        with _profiles_lock:
            if pid not in _profiles:
                return jsonify({"error": "Profile not found", "code": "profile_not_found"}), 404
            profiles = {key: value for key, value in _profiles.items() if key != pid}
            with _schedules_lock:
                disabled = {sid: {**schedule, "enabled": False} for sid, schedule in _schedules.items()
                            if isinstance(schedule, dict) and schedule.get("profile_id") == pid}
                if disabled:
                    _store_profiles_and_schedules(profiles, {**_schedules, **disabled})
                else:
                    _store_profiles(profiles)
        return jsonify({"ok": True})

    # ── Schedules ──

    @app.route("/api/schedules", methods=["GET"])
    def api_schedules_get():
        with _schedules_lock:
            return jsonify(list(_schedules.values()))

    @app.route("/api/schedules", methods=["POST"])
    def api_schedules_post():
        body = request.get_json(force=True, silent=True)
        try:
            schedule = _schedule_data(body)
        except ValueError as error:
            return jsonify(_refusal_body(error, "Invalid schedule configuration", "invalid_schedule_config")), 400
        sid = str(uuid.uuid4())
        schedule.update({
            "id": sid, "name": body.get("name", f"Schedule {sid[:8]}"),
            "created_at":     datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_run":       "",
            "language":       i18n.current(),
        })
        with _profiles_lock:
            if schedule["profile_id"] not in _profiles:
                return jsonify({"error": "Profile not found", "code": "profile_not_found"}), 400
            with _schedules_lock:
                _store_schedules({**_schedules, sid: schedule})
        return jsonify(schedule), 201

    @app.route("/api/schedules/<sid>", methods=["PUT"])
    def api_schedules_put(sid):
        body = request.get_json(force=True, silent=True)
        with _profiles_lock:
            with _schedules_lock:
                if sid not in _schedules:
                    return jsonify({"error": "Schedule not found", "code": "schedule_not_found"}), 404
                if isinstance(body, dict) and body.keys() == {"enabled"} and body["enabled"] is False:
                    s = dict(_schedules[sid], enabled=False)  # turning a schedule off needs no valid record
                else:
                    stored = {key: value for key, value in _schedules[sid].items() if key != "nmap_flags"}
                    try:
                        s = _schedule_data(body, stored)
                    except ValueError as error:
                        return jsonify(_refusal_body(error, "Invalid schedule configuration", "invalid_schedule_config")), 400
                    if s["profile_id"] not in _profiles:
                        return jsonify({"error": "Profile not found", "code": "profile_not_found"}), 400
                    s["language"] = i18n.current()
                old = {"timezone": "UTC", **_schedules[sid]}  # one saved before there was a choice means UTC
                if s["enabled"] is True and (old.get("enabled", True) is not True or any(
                        old.get(key) != s.get(key) for key in ("type", "time_utc", "weekday", "timezone", "interval_value", "interval_unit"))):
                    # A slot that passed before this change is not owed a catch-up run (see _slot_due), and an
                    # interval starts anew.
                    s["armed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                _store_schedules({**_schedules, sid: s})
        return jsonify(s)

    @app.route("/api/schedules/<sid>", methods=["DELETE"])
    def api_schedules_delete(sid):
        with _schedules_lock:
            if sid not in _schedules:
                return jsonify({"error": "Schedule not found", "code": "schedule_not_found"}), 404
            _store_schedules({key: value for key, value in _schedules.items() if key != sid})
        with _schedule_last_run_lock:
            _schedule_last_run.pop(sid, None)
        return jsonify({"ok": True})

    return app


# ── Public entry point ────────────────────────────────────────────────────────

def reset_web_account():
    """Local recovery only; rotate credentials and invalidate active sessions."""
    store = AccountStore(data_dir() / ACCOUNT_FILE)
    credentials = store.reset()
    show_credentials(credentials, store.path)


def _quiet_request_handler():
    """Request handler that does not advertise the Werkzeug and Python versions in the Server header."""
    from werkzeug.serving import WSGIRequestHandler

    class QuietRequestHandler(WSGIRequestHandler):
        def version_string(self):
            return "AutoPWN-Suite"

    return QuietRequestHandler


def start_server(host: str = "127.0.0.1", port: int = 8080, version: str = "Unkown", *, offline=False, database=None) -> None:
    """Start the web UI server and block until Ctrl+C."""
    global __version__, _OFFLINE_ONLY, _VULNERABILITY_DB, _start_commit, _start_version
    __version__ = version
    _start_commit = update_checker.current_commit()
    _start_version = update_checker.installed_version()
    _OFFLINE_ONLY = offline
    _VULNERABILITY_DB = database
    if not FLASK_AVAILABLE:
        raise RuntimeError("Flask is not installed. Run:  pip install flask flask-cors")

    try:
        named_hosts = allowed_hosts(os.environ.get("AUTOPWN_WEB_ALLOWED_HOSTS", ""))
    except ValueError as error:
        raise SystemExit(f"Error: {error}") from None

    _STATIC_DIR.mkdir(exist_ok=True)

    if not (_STATIC_DIR / "index.html").exists():
        raise FileNotFoundError(
            f"index.html not found at: {_STATIC_DIR / 'index.html'}\n"
            "Make sure autopwn_suite/web_ui_static/index.html exists."
        )

    # Load persisted data, after restricting the files that an earlier release wrote with the process umask
    _tighten_data_files()
    _load_settings()
    _load_profiles()
    _load_schedules()

    app = _build_app(_STATIC_DIR, bind_host=host)

    # Authentication must initialize successfully before scheduled work starts.
    threading.Thread(target=_scheduler_loop, daemon=True).start()

    import logging as _logging
    _logging.getLogger("werkzeug").setLevel(_logging.ERROR)

    display_host = "localhost" if host in ("0.0.0.0", "127.0.0.1") else host
    print("\n  AutoPWN Suite — Web UI")
    print(f"  http://{display_host}:{port}\n")
    if host not in ("127.0.0.1", "::1", "localhost"):
        print("  Listening beyond localhost: remote clients must use HTTPS (terminate TLS in a reverse proxy\n"
              "  and set AUTOPWN_WEB_SECURE_COOKIE=1) and the service should be firewalled.\n")
    if os.environ.get("AUTOPWN_WEB_SECURE_COOKIE") == "1" and not named_hosts:
        print("  Requests for any host name are answered. List your proxy's names in AUTOPWN_WEB_ALLOWED_HOSTS\n"
              "  to refuse the others.\n")

    # An explicit debug=False keeps FLASK_DEBUG (or a .env file) from adding Werkzeug's debugger outside sign-in.
    app.run(host=host, port=port, debug=False, threaded=True, use_reloader=False, request_handler=_quiet_request_handler())
