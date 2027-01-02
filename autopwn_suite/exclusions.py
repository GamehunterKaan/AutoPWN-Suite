# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The hosts a scan must leave out: `--exclude`, `--exclude-file` and the Exclude fields of the dashboard."""

import re
from ipaddress import ip_address, ip_network
from socket import getaddrinfo
from urllib.parse import urlsplit

_NAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_.])?")
_OCTET = re.compile(r"0|[1-9][0-9]*")


def _addresses(entry):
    """What an entry leaves out: a network, or four ranges of octets. None for a hostname; ValueError for anything else."""
    if re.fullmatch(r"[0-9.*-]+", entry):  # an IPv4 address, or one with ranges such as 10.0.0-3.*
        ranges = []
        for octet in entry.split("."):
            first, dash, last = octet.partition("-") if octet != "*" else ("0", "-", "255")
            end = last if dash else first
            # Leading zeros are read as octal by Nmap (010 -> 8) while int() reads decimal (10).
            if not (_OCTET.fullmatch(first) and _OCTET.fullmatch(end)):
                raise ValueError
            low, high = int(first), int(end)
            if not low <= high <= 255:
                raise ValueError
            ranges.append(range(low, high + 1))
        if len(ranges) != 4:
            raise ValueError
        return ranges
    if "/" in entry or ":" in entry:
        return ip_network(entry, strict=False)
    if not _NAME.fullmatch(entry):
        raise ValueError
    return None


def parse_exclusions(text) -> list:
    """The entries of `text`, separated by commas or blanks: addresses, networks, IPv4 ranges and hostnames.

    ValueError for any other entry: one that Nmap reads differently could leave a host in the scan."""
    entries = [entry for entry in re.split(r"[\s,]+", text) if entry]
    for entry in entries:
        try:
            _addresses(entry)
        except ValueError:
            raise ValueError(f"Not an address, network, range or hostname to exclude: {entry}") from None
    return list(dict.fromkeys(entries))


def _resolve(host) -> set:
    try:
        return {ip_address(host.split("%")[0])}
    except ValueError:
        pass
    try:
        return {ip_address(row[4][0].split("%")[0]) for row in getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return set()


def is_network_target(host: str) -> bool:
    """Whether `host` is a CIDR network or IPv4 range rather than a single host or URL."""
    raw = str(host).strip()
    if not raw or "://" in raw:
        return False
    if re.fullmatch(r"[0-9.*,-]+", raw) and re.search(r"[*,-]", raw):
        return True
    if "/" in raw:
        try:
            ip_network(raw, strict=False)
            return True
        except ValueError:
            return False
    return False


def _target_host(host: str) -> str | None:
    """The single hostname or IP address of `host` (bare host, host:port, or URL), or None for a network/range."""
    raw = host.strip()
    if not raw or is_network_target(raw):
        return None
    if "://" in raw:
        try:
            return urlsplit(raw).hostname
        except ValueError:
            return None
    if "/" in raw:
        try:
            return urlsplit(f"//{raw}").hostname
        except ValueError:
            return None
    try:
        ip_address(raw.split("%")[0])
        return raw
    except ValueError:
        pass
    if ":" in raw or raw.startswith("["):
        try:
            return urlsplit(f"//{raw}").hostname
        except ValueError:
            return None
    return raw


def is_excluded(host, exclude) -> bool:
    """Whether `host`, one address or hostname, is on the list, by its text or by any address it resolves to.

    Nmap applies the list itself. This is for a host that no Nmap run filtered: the target of a website-only scan,
    or one that is scanned without discovery. A network or range is never excluded here; Nmap leaves parts of it out."""
    if not exclude:
        return False
    target = _target_host(host)
    if not target:
        return False
    if target.lower().rstrip(".") in (entry.lower().rstrip(".") for entry in exclude):
        return True
    addresses = _resolve(target)
    for entry in exclude if addresses else ():
        left_out = _addresses(entry)
        if left_out is None:
            if addresses & _resolve(entry):
                return True
        elif isinstance(left_out, list):
            if any(address.version == 4 and all(octet in allowed for octet, allowed in zip(address.packed, left_out, strict=True))
                   for address in addresses):
                return True
        elif any(address in left_out for address in addresses):
            return True
    return False
