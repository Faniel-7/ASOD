import pytest

from security.parsers.wsp import (
    WSP_PDU_TYPE_CONFIRMED_PUSH,
    WSP_PDU_TYPE_PUSH,
)
from security.parsers.wsp_message import (
    WSPMessageParseError,
    parse_wsp_push_message,
)


def test_parse_complete_push_message():
    data = b"\x01\x06\x01\xae\x00"

    result = parse_wsp_push_message(data)

    assert result.transaction_id == 1
    assert result.pdu_type == WSP_PDU_TYPE_PUSH
    assert result.content_type.media_type_code == 0x2E
    assert result.additional_headers == b""
    assert result.parsed_headers == ()
    assert result.body == b"\x00"


def test_parse_confirmed_push_message():
    data = b"\x02\x07\x01\xae\x00"

    result = parse_wsp_push_message(data)

    assert result.pdu_type == WSP_PDU_TYPE_CONFIRMED_PUSH


def test_parse_and_preserve_additional_headers():
    data = b"\x01\x06\x03\xae\x8a\x81\x00"

    result = parse_wsp_push_message(data)

    assert result.content_type.media_type_code == 0x2E
    assert result.additional_headers == b"\x8a\x81"
    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x0A
    assert result.parsed_headers[0].raw_value == b"\x81"
    assert result.body == b"\x00"


def test_parse_content_type_with_parameters():
    data = b"\x01\x06\x04\x03\xae\x81\x81\x00"

    result = parse_wsp_push_message(data)

    assert result.content_type.media_type_code == 0x2E
    assert len(result.content_type.parameters) == 1
    assert result.body == b"\x00"


def test_reject_empty_header_section():
    data = b"\x01\x06\x00"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_reject_invalid_content_type():
    data = b"\x01\x06\x01\x00"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_reject_invalid_pdu_framing():
    data = b"\x01\x06\x05\xae"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_reject_malformed_additional_headers():
    data = b"\x01\x06\x03\xae\x8a\x03"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_reject_malformed_application_header():
    data = b"\x01\x06\x05\xae" + b"X-Test"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_content_length():
    data = b"\x01\x06\x03\xae\x8d\x85hello"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x0D
    assert result.parsed_headers[0].raw_value == b"\x85"
    assert result.body == b"hello"


def test_reject_message_with_truncated_content_length():
    data = b"\x01\x06\x04\xae\x8d\x02\x01"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_reject_message_with_content_length_mismatch():
    data = b"\x01\x06\x03\xae\x8d\x85hell"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_content_range():
    data = b"\x01\x06\x06\xae\xbe\x03\x00\x88\x01body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x3E
    assert result.parsed_headers[0].raw_value == b"\x03\x00\x88\x01"
    assert result.body == b"body"


def test_reject_message_with_truncated_content_range():
    data = b"\x01\x06\x05\xae\xbe\x02\x00\x81"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_content_location():
    value = b"https://example.test/item\x00"
    header_section = b"\xae\x8e" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x0E
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_unterminated_content_location():
    value = b"https://example.test/item"
    header_section = b"\xae\x8e" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_and_preserve_deprecated_content_base():
    value = b"legacy-content-base-value"
    header_section = b"\xae\x8a" + value + b"\x00"
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x0A
    assert result.parsed_headers[0].raw_value == value + b"\x00"
    assert result.body == b"body"


def test_parse_message_with_valid_date():
    value = b"\x04\x35\x3f\x45\x11"
    header_section = b"\xae\x92" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x12
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_parse_message_with_valid_expires():
    value = b"\x01\x05"
    header_section = b"\xae\x94" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x14
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_short_integer_date():
    header_section = b"\xae\x92\x85"
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_last_modified():
    value = b"\x04\x35\x3f\x45\x11"
    header_section = b"\xae\x9d" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x1D
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_short_integer_last_modified():
    header_section = b"\xae\x9d\x85"
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_etag():
    value = b"tag-123\x00"
    header_section = b"\xae\x93" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x13
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_unterminated_etag():
    value = b"tag-123"
    header_section = b"\xae\x93" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


@pytest.mark.parametrize("field_code", [0x17, 0x1B])
def test_parse_message_with_conditional_date_headers(field_code):
    value = b"\x01\x05"
    header_section = bytes([0xAE, 0x80 | field_code]) + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == field_code
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


@pytest.mark.parametrize("field_code", [0x17, 0x1B])
def test_reject_message_with_invalid_conditional_date(field_code):
    header_section = bytes([0xAE, 0x80 | field_code, 0x85])
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_host():
    value = b"example.com\x00"
    header_section = b"\xae\x96" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x16
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_unterminated_host():
    value = b"example.com"
    header_section = b"\xae\x96" + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_location():
    value = b"https://example.test/path" + bytes([0])
    header_section = bytes([0xAE, 0x80 | 0x1C]) + value
    data = bytes([0x01, 0x06, len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x1C
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_unterminated_location():
    value = b"example.test"
    header_section = bytes([0xAE, 0x80 | 0x1C]) + value
    data = bytes([0x01, 0x06, len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


def test_parse_message_with_valid_from():
    value = b"alice@example.com\x00"
    header_section = bytes([0xAE, 0x80 | 0x15]) + value
    data = bytes([0x01, 0x06, len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == 0x15
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


def test_reject_message_with_invalid_from():
    value = b"not-an-email\x00"
    header_section = bytes([0xAE, 0x80 | 0x15]) + value
    data = bytes([0x01, 0x06, len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)


@pytest.mark.parametrize(
    ("field_code", "value"),
    [
        (0x2F, b"\x85"),
        (0x2F, b"app://example.test\x00"),
        (0x30, b"https://example.test/content\x00"),
        (0x31, b"https://example.test/initiator\x00"),
        (0x3F, b"\x04\x35\x3f\x45\x11"),
        (0x40, b"<content-123>\x00"),
    ],
)
def test_full_message_validates_recent_wap_headers(field_code, value):
    header_section = b"\xae" + bytes([0x80 | field_code]) + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    result = parse_wsp_push_message(data)

    assert len(result.parsed_headers) == 1
    assert result.parsed_headers[0].field_code == field_code
    assert result.parsed_headers[0].raw_value == value
    assert result.body == b"body"


@pytest.mark.parametrize(
    ("field_code", "value"),
    [
        (0x2F, b"\x05\x01"),
        (0x2F, b"app://example.test"),
        (0x30, b"https://example.test/content"),
        (0x31, b"https://example.test/initiator"),
        (0x3F, b"\x85"),
        (0x40, b"\x7f<content-123>"),
    ],
)
def test_full_message_rejects_malformed_recent_wap_headers(field_code, value):
    header_section = b"\xae" + bytes([0x80 | field_code]) + value
    data = b"\x01\x06" + bytes([len(header_section)]) + header_section + b"body"

    with pytest.raises(WSPMessageParseError):
        parse_wsp_push_message(data)
