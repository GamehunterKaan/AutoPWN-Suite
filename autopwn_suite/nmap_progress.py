# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Own Nmap subprocesses, drain XML output and optionally stream task progress."""

import ipaddress
import math
import re
import shlex
import subprocess
import tempfile
import threading
import time
from xml.etree import ElementTree

from autopwn_suite.subprocess_env import child_environment
from autopwn_suite.text import printable


class ScanCancelled(RuntimeError):
    pass


_TASK = re.compile(rb"<(taskbegin|taskprogress|taskend)\b[^>]*?/>")


def report_progress(line, callback):
    for match in _TASK.finditer(line):
        try:
            element = ElementTree.fromstring(match.group())
            percent = None
            if element.tag == "taskend":
                percent = 100.0
            elif element.tag == "taskprogress":
                percent = float(element.attrib["percent"])
                if not math.isfinite(percent) or not 0 <= percent <= 100:
                    continue
            callback(element.attrib["task"], percent)
        except (ElementTree.ParseError, ValueError, KeyError):
            # Progress is optional; malformed statistics must not damage results.
            continue


def _tokens(value):
    if isinstance(value, str):
        return shlex.split(value)
    if isinstance(value, (list, tuple)) and all(isinstance(token, str) for token in value):
        return list(value)
    raise TypeError("Nmap targets and arguments must be strings or lists of strings")


def check_flags(arguments, exclude=()):
    """Return the Nmap arguments as a list, or raise ValueError for ones that would break the XML output or replace `exclude`."""
    flags = _tokens(arguments)
    # Nmap uses only the last exclusion list it is given, so a second one would put hosts back into the scan.
    if exclude and any((_option_name(flag) or "").startswith("exclude") for flag in flags):
        raise ValueError("Exclude hosts either with --exclude and --exclude-file or in the Nmap flags, not both")
    if any(replaces_xml_output(flag) for flag in flags):
        raise ValueError("XML scan output cannot be redirected")
    return flags


def check_targets(hosts):
    """The target tokens Nmap would get; ValueError for an unmatched quote or a target that is an Nmap option."""
    targets = _tokens(" ".join(hosts) if isinstance(hosts, (list, tuple)) else hosts)
    if any(target.startswith("-") for target in targets):
        raise ValueError("Targets cannot contain Nmap options")
    return targets


# Nmap reads options with getopt_long_only: "-" and "--" are interchangeable, a unique prefix of a long
# option is enough, and "-6o file" is the short options -6 and -o. Options are therefore matched by name.
_OWNED_OUTPUT = ("resume", "append-output", "append_output")
_FILE_OPTIONS = _OWNED_OUTPUT + ("excludefile", "datadir", "servicedb", "versiondb", "stylesheet")
# Real options that share a prefix with, or start like, the file options above.
_OTHER_OPTIONS = frozenset(("data", "exclude", "version", "open", "osscan-limit", "osscan-guess", "iR", "iflist"))
_SHORT_WITHOUT_ARGUMENT = "46AFfhInqRrV"


def _option_name(flag):
    """The option an Nmap argument spells, or None when it is not an option."""
    if len(flag) < 2 or not flag.startswith("-"):
        return None
    return flag.lstrip("-").split("=", 1)[0] or None


def _is_ipv6(target):
    try:
        return ipaddress.ip_network(target.split("%", 1)[0], strict=False).version == 6
    except ValueError:
        return False


def _abbreviates(name, options):
    return len(name) >= 2 and any(option.startswith(name) for option in options)


def replaces_xml_output(flag):
    """Whether an Nmap argument would replace or continue the XML output this module owns."""
    name = _option_name(flag)
    return name is not None and (name[:2] in ("oX", "oA") or _abbreviates(name, _OWNED_OUTPUT))


def uses_files(flag):
    """Whether an Nmap argument names a file to write, read or replace (output, input, data and stylesheet files)."""
    name = _option_name(flag)
    if name is None or name in _OTHER_OPTIONS:
        return False
    if replaces_xml_output(flag) or _abbreviates(name, _FILE_OPTIONS):
        return True
    if flag.startswith("--"):
        return name.startswith(("o", "iL"))
    # -o and -m (the -oM alias) write a file and -i reads one. A single-dash spelling of a long option that starts with
    # one of them (-max-retries) is therefore refused as well; write long options with "--".
    return name.lstrip(_SHORT_WITHOUT_ARGUMENT)[:1] in ("o", "i", "m")


# The options scan_with_progress puts after the executable for its own XML output and progress reports.
_XML_OUTPUT = ["-oX", "-"]
_PROGRESS_OPTIONS = ["-v", "--stats-every", "1s"]


def scan_with_progress(scanner, hosts, arguments, progress=None, should_stop=None, *, timeout=None, exclude=()):
    """Run only this job's Nmap process; drain both pipes and stop it on request. Nmap sends nothing to the `exclude` hosts."""
    scanner.clear()
    flags = check_flags(arguments, exclude)
    targets = _tokens(hosts)
    if any(target.startswith("-") for target in targets):
        raise ValueError("Targets cannot contain Nmap options")
    if progress is not None and not callable(progress):
        raise TypeError("Nmap progress must be a callback")
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("Nmap timeout must be a positive finite number")
    # Verbosity exposes task begin/end; statistics expose each task's percentage.
    command = [scanner._nmap_path, *_XML_OUTPUT]
    if progress is not None:
        command += _PROGRESS_OPTIONS
    if targets and "-6" not in flags and all(_is_ipv6(target) for target in targets):
        command.append("-6")  # Without it Nmap skips IPv6 targets and still exits 0 with no hosts.
    command += targets + flags
    if exclude:
        command += ["--exclude", ",".join(exclude)]
    should_stop = should_stop or (lambda: False)
    if should_stop():
        raise ScanCancelled("Scan stopped by user")
    deadline = time.monotonic() + timeout if timeout is not None else None

    errors = []
    with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as output, tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as error_output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, bufsize=65536, env=child_environment(),
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), shell=False)

        def drain(stream, destination, report=False):
            failed = False
            try:
                for line in iter(stream.readline, b""):
                    if failed:
                        continue
                    try:
                        destination.write(line)
                        if report and progress is not None:
                            report_progress(line, progress)
                    except Exception as exc:
                        errors.append(exc)
                        failed = True  # Continue draining so Nmap cannot deadlock.
            except Exception as exc:
                errors.append(exc)

        started_readers = []
        cancelled = False
        timed_out = False
        try:
            # Reader construction can fail too; the child already belongs to us.
            for stream, destination, report in ((process.stdout, output, True),
                                                (process.stderr, error_output, False)):
                reader = threading.Thread(target=drain, args=(stream, destination, report), daemon=True)
                reader.start()
                started_readers.append(reader)
            while True:
                if errors:
                    break
                if should_stop():
                    cancelled = True
                    break
                wait_timeout = 0.25
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    wait_timeout = min(wait_timeout, remaining)
                try:
                    process.wait(timeout=wait_timeout)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for reader in started_readers:
                reader.join()
            process.stdout.close()
            process.stderr.close()
        if cancelled or should_stop():
            raise ScanCancelled("Scan stopped by user")
        if timed_out:
            raise TimeoutError(f"Nmap scan exceeded timeout of {timeout} seconds")
        if errors:
            raise RuntimeError("Could not read Nmap scan output") from errors[0]
        output.seek(0)
        error_output.seek(0)
        xml = output.read()
        stderr = error_output.read().decode("utf-8", errors="replace")
        if process.returncode:
            # Nmap quotes names it resolved, so the message is cleaned like every other text a scanned host can influence.
            raise RuntimeError(printable(stderr, multiline=True).strip() or "Nmap scan failed")
        return scanner.load_xml(xml, stderr=stderr)
