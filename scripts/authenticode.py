#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Check that an Authenticode-signed Windows binary is an unsigned build plus a signature, and nothing else.

Signing a PE file appends the signature (the certificate table) at the end of the file, pads the file before it
to a multiple of 8 bytes, and writes the table's location and the PE checksum into the headers. Removing the
signature again does not restore the checksum or drop the padding, so a reproducible rebuild cannot be compared
with the signed release byte for byte. This compares everything else: the headers with those two fields cleared,
and every byte up to the certificate table, which may end in at most 7 zero bytes of padding.

    python scripts/authenticode.py UNSIGNED SIGNED

exits 0 when SIGNED is UNSIGNED plus a signature, and 1 with a reason otherwise.
"""
import argparse
import struct
import sys
from pathlib import Path

SECURITY_DIRECTORY = 4  # IMAGE_DIRECTORY_ENTRY_SECURITY


def _fields(data):
    """Offsets of the PE checksum and the certificate table directory entry, or ValueError."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe + 24
    if len(data) < optional + 2 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        count_at, directories = optional + 92, optional + 96
    elif magic == 0x20B:
        count_at, directories = optional + 108, optional + 112
    else:
        raise ValueError("unknown PE optional header")
    entry = directories + SECURITY_DIRECTORY * 8
    if len(data) < entry + 8 or struct.unpack_from("<I", data, count_at)[0] <= SECURITY_DIRECTORY:
        raise ValueError("PE headers are truncated")
    return optional + 64, entry


def _cleared(data, checksum, entry):
    data = bytearray(data)
    data[checksum:checksum + 4] = bytes(4)
    data[entry:entry + 8] = bytes(8)
    return bytes(data)


def unsigned_part(signed):
    """SIGNED without its certificate table, with the checksum and the table's entry cleared, or ValueError."""
    checksum, entry = _fields(signed)
    offset, size = struct.unpack_from("<II", signed, entry)
    if size == 0:
        raise ValueError("the file carries no signature")
    if offset % 8 or offset <= entry + 8 or offset + size != len(signed):
        raise ValueError("the signature is not one certificate table at the end of the file")
    return _cleared(signed[:offset], checksum, entry)


def compare(unsigned, signed):
    """None when SIGNED is UNSIGNED plus a signature; otherwise the reason it is not. ValueError for a non-PE file."""
    checksum, entry = _fields(unsigned)
    if struct.unpack_from("<II", unsigned, entry) != (0, 0):
        return "the unsigned file already carries a signature"
    body = unsigned_part(signed)
    padding = len(body) - len(unsigned)
    if not 0 <= padding < 8 or any(body[len(unsigned):]):
        return "the signed file holds more than the unsigned file and a signature"
    if body[:len(unsigned)] != _cleared(unsigned, checksum, entry):
        return "the signed file differs from the unsigned file outside the signature"
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("unsigned", type=Path)
    parser.add_argument("signed", type=Path)
    args = parser.parse_args(argv)
    try:
        reason = compare(args.unsigned.read_bytes(), args.signed.read_bytes())
    except ValueError as error:
        reason = str(error)
    if reason:
        print(f"Not the same binary: {reason}.", file=sys.stderr)
        return 1
    print("The signed file is the unsigned build plus an Authenticode signature.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
