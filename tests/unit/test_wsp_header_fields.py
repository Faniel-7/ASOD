import pytest

from security.parsers.wsp_header_fields import (
    WSPHeaderFieldsParseError,
    parse_wsp_header_fields,
)


def test_parse_numeric_header_with_length_value():
    result = parse_wsp_header_fields(b"\x8A\x01A")

    assert len(result) == 1
    assert result[0].field_code == 0x0A
    assert result[0].code_page == 1
    assert result[0].raw_value == b"\x01A"


def test_parse_numeric_header_with_short_integer():
    result = parse_wsp_header_fields(b"\x8A\x81")

    assert result[0].raw_value == b"\x81"


def test_parse_numeric_header_with_text_value():
    result = parse_wsp_header_fields(b"\x8Ahello\x00")

    assert result[0].raw_value == b"hello\x00"


def test_parse_numeric_header_with_extended_length():
    result = parse_wsp_header_fields(b"\x8A\x1F\x01A")

    assert result[0].raw_value == b"\x1F\x01A"


def test_parse_application_header():
    result = parse_wsp_header_fields(
        b"X-Test\x00hello\x00"
    )

    assert result[0].name == "X-Test"
    assert result[0].field_code is None
    assert result[0].raw_value == b"hello\x00"


def test_parse_shortcut_code_page_shift():
    result = parse_wsp_header_fields(
        b"\x10\x8A\x81"
    )

    assert result[0].code_page == 0x10


def test_parse_explicit_code_page_shift():
    result = parse_wsp_header_fields(
        b"\x7F\x40\x8A\x81"
    )

    assert result[0].code_page == 0x40


def test_parse_multiple_headers():
    result = parse_wsp_header_fields(
        b"\x8A\x81\x8B\x82"
    )

    assert len(result) == 2
    assert result[0].field_code == 0x0A
    assert result[1].field_code == 0x0B


def test_reject_empty_input_field_name():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"\x00")


def test_reject_truncated_code_page_shift():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"\x7F")


def test_reject_truncated_length_value():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"\x8A\x03A")


def test_reject_unterminated_text_value():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"\x8Ahello")


def test_reject_unterminated_application_header_name():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"X-Test")


def test_reject_invalid_application_header_name():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(b"Bad:Name\x00value\x00")


def test_reject_non_bytes_input():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields("not bytes")
def test_numeric_header_resolves_registered_name():
    result = parse_wsp_header_fields(b"\xAF\x81")

    assert result[0].field_code == 0x2F
    assert result[0].registered_name == "X-Wap-Application-Id"
    assert result[0].name is None


def test_unknown_numeric_header_has_no_registered_name():
    result = parse_wsp_header_fields(b"\xC8\x81")

    assert result[0].field_code == 0x48
    assert result[0].registered_name is None


def test_parse_application_header_with_quoted_high_bit_text():
    result = parse_wsp_header_fields(
        b"X-Test\x00\x7f\x80value\x00"
    )

    assert result[0].name == "X-Test"
    assert result[0].raw_value == b"\x7f\x80value\x00"


def test_reject_application_header_high_bit_text_without_quote():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(
            b"X-Test\x00\x80value\x00"
        )


def test_reject_application_header_unnecessary_quote_marker():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(
            b"X-Test\x00\x7fhello\x00"
        )


def test_reject_application_header_control_characters():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(
            b"X-Test\x00hello\x01world\x00"
        )


def test_parse_numeric_header_with_quoted_high_bit_text():
    result = parse_wsp_header_fields(
        b"\x8A\x7f\x80value\x00"
    )

    assert result[0].raw_value == b"\x7f\x80value\x00"


def test_reject_numeric_header_unnecessary_quote_marker():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(
            b"\x8A\x7fhello\x00"
        )


def test_reject_numeric_header_text_control_characters():
    with pytest.raises(WSPHeaderFieldsParseError):
        parse_wsp_header_fields(
            b"\x8Ahello\x01world\x00"
        )
