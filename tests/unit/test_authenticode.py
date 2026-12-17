# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""The release accepts a signed Windows binary only when it is the reproducible build plus a signature."""
import importlib.util
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("authenticode", ROOT / "scripts" / "authenticode.py")
authenticode = importlib.util.module_from_spec(spec)
spec.loader.exec_module(authenticode)


def pe_file(magic=0x20B, tail=b"overlay-archive"):
    """A minimal PE layout: DOS header, PE signature, COFF header, optional header with 16 data directories."""
    data = bytearray(0x40)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    optional_size = 240 if magic == 0x20B else 224
    data += b"PE\0\0" + bytes(20) + bytearray(optional_size)
    optional = 0x40 + 24
    struct.pack_into("<H", data, optional, magic)
    struct.pack_into("<I", data, optional + (108 if magic == 0x20B else 92), 16)
    struct.pack_into("<I", data, optional + 64, 0x1234)  # the checksum the build wrote
    return bytes(data + b"section bytes" + tail)


def sign(unsigned, magic=0x20B, certificate=b"\x08\x00\x00\x00\x00\x02\x02\x00signature"):
    """What signtool does: pad to 8 bytes, append the certificate table, point the directory at it, new checksum."""
    data = bytearray(unsigned) + bytes(-len(unsigned) % 8)
    optional = 0x40 + 24
    entry = optional + (112 if magic == 0x20B else 96) + 4 * 8
    struct.pack_into("<II", data, entry, len(data), len(certificate))
    struct.pack_into("<I", data, optional + 64, 0xBEEF)
    return bytes(data + certificate)


@pytest.mark.parametrize("magic", [0x20B, 0x10B])
@pytest.mark.parametrize("tail", [b"", b"x", b"1234567", b"12345678"])
def test_a_signed_copy_of_the_build_matches_whatever_padding_it_needed(magic, tail):
    unsigned = pe_file(magic, tail)
    assert authenticode.compare(unsigned, sign(unsigned, magic)) is None


def test_a_changed_byte_outside_the_signature_is_refused():
    unsigned = pe_file()
    signed = bytearray(sign(unsigned))
    signed[0x40 + 24 + 240 + 3] ^= 1
    assert "differs" in authenticode.compare(unsigned, bytes(signed))


def test_appended_bytes_before_the_signature_are_refused():
    unsigned = pe_file(tail=b"12345678")
    assert "more than" in authenticode.compare(unsigned, sign(unsigned + b"\0" * 8))
    assert "more than" in authenticode.compare(unsigned, sign(unsigned + b"extra"))


def test_a_build_of_another_length_is_refused():
    unsigned = pe_file(tail=b"12345678")
    assert authenticode.compare(unsigned, sign(pe_file(tail=b"1234"))) is not None


def test_an_unsigned_file_or_a_signed_build_is_refused():
    unsigned = pe_file()
    with pytest.raises(ValueError, match="no signature"):
        authenticode.compare(unsigned, unsigned)
    assert "already carries" in authenticode.compare(sign(unsigned), sign(unsigned))


def test_a_signature_that_is_not_at_the_end_is_refused():
    unsigned = pe_file()
    with pytest.raises(ValueError, match="at the end"):
        authenticode.compare(unsigned, sign(unsigned) + b"trailing")


@pytest.mark.parametrize("data", [b"", b"MZ" + bytes(100), b"PE" * 64, pe_file(magic=0x107)],
                         ids=["empty", "no-pe-header", "no-dos-header", "unknown-magic"])
def test_a_file_that_is_not_a_pe_file_is_refused(data):
    with pytest.raises(ValueError):
        authenticode.compare(data, sign(pe_file()))


def test_the_command_line_reports_the_result(tmp_path, capsys):
    unsigned, signed = tmp_path / "unsigned.exe", tmp_path / "signed.exe"
    unsigned.write_bytes(pe_file())
    signed.write_bytes(sign(pe_file()))
    assert authenticode.main([str(unsigned), str(signed)]) == 0
    assert authenticode.main([str(signed), str(signed)]) == 1
    assert authenticode.main([str(unsigned), str(unsigned)]) == 1
    assert "Not the same binary: the file carries no signature." in capsys.readouterr().err
