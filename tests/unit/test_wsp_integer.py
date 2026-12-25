import pytest

from security.parsers.wsp_integer import (
    WSPIntegerParseError,
    read_wsp_integer,
)


def test_read_short_integer():
    assert read_wsp_integer(b"\x85") == (5, 1)


def test_read_long_integer():
    assert read_wsp_integer(b"\x02\x01\x00") == (256, 3)


def test_reject_missing_integer():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"")


def test_reject_truncated_long_integer():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"\x02\x01")


def test_reject_unnecessary_leading_zero():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"\x02\x00\x80")


def test_reject_long_integer_that_fits_short_form():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"\x01\x05")


def test_reject_invalid_offset():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"\x85", -1)


def test_reject_non_integer_offset():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer(b"\x85", True)


def test_reject_non_bytes_input():
    with pytest.raises(WSPIntegerParseError):
        read_wsp_integer("not bytes")
