import pytest

from security.parsers.wsp import (
    MAX_MESSAGE_SIZE,
    ParsedWSPPush,
    WSPParseError,
    decode_uintvar,
    parse_wsp_push_pdu,
)


def test_decode_uintvar_zero():
    assert decode_uintvar(b"\x00") == (0, 1)


def test_decode_uintvar_single_byte():
    assert decode_uintvar(b"\x7f") == (127, 1)


def test_decode_uintvar_multiple_bytes():
    assert decode_uintvar(b"\x81\x00") == (128, 2)


def test_decode_uintvar_maximum_32_bit_value():
    assert decode_uintvar(b"\x8f\xff\xff\xff\x7f") == (
        0xFFFFFFFF,
        5,
    )


def test_decode_uintvar_rejects_truncated_value():
    with pytest.raises(WSPParseError):
        decode_uintvar(b"\x81")


def test_decode_uintvar_rejects_more_than_five_bytes():
    with pytest.raises(WSPParseError):
        decode_uintvar(b"\x81\x80\x80\x80\x80\x00")


def test_decode_uintvar_rejects_value_above_32_bits():
    with pytest.raises(WSPParseError):
        decode_uintvar(b"\x90\xff\xff\xff\x7f")


def test_decode_uintvar_rejects_non_minimal_encoding():
    with pytest.raises(WSPParseError):
        decode_uintvar(b"\x80\x01")


def test_decode_uintvar_rejects_invalid_offset():
    with pytest.raises(WSPParseError):
        decode_uintvar(b"\x00", offset=-1)


def test_decode_uintvar_rejects_non_bytes_input():
    with pytest.raises(WSPParseError):
        decode_uintvar(bytearray(b"\x00"))


def test_parse_wsp_push_pdu():
    result = parse_wsp_push_pdu(
        b"\x01\x06\x02\xaa\xbb\xcc"
    )

    assert result == ParsedWSPPush(
        transaction_id=1,
        pdu_type=0x06,
        header_length=2,
        header=b"\xaa\xbb",
        body=b"\xcc",
    )


def test_parse_confirmed_push_pdu():
    result = parse_wsp_push_pdu(
        b"\x02\x07\x01\xaa\xbb"
    )

    assert result.pdu_type == 0x07
    assert result.header == b"\xaa"
    assert result.body == b"\xbb"


def test_parse_pdu_with_empty_header():
    result = parse_wsp_push_pdu(b"\x01\x06\x00")

    assert result.header == b""
    assert result.body == b""


def test_parse_pdu_rejects_short_input():
    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(b"\x01\x06")


def test_parse_pdu_rejects_truncated_uintvar():
    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(b"\x01\x06\x80")


def test_parse_pdu_rejects_unsupported_type():
    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(b"\x01\x05\x00")


def test_parse_pdu_rejects_header_length_exceeding_data():
    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(b"\x01\x06\x05\xaa")


def test_parse_pdu_rejects_oversized_input():
    data = b"\x00" * (MAX_MESSAGE_SIZE + 1)

    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(data)


def test_parse_pdu_rejects_non_bytes_input():
    with pytest.raises(WSPParseError):
        parse_wsp_push_pdu(bytearray(b"\x01\x06\x00"))
