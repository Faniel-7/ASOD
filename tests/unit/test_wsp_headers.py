import pytest

from security.parsers.wsp_headers import (
    ParsedContentType,
    WSPHeaderParseError,
    parse_content_type,
)


def test_parse_numeric_constrained_media_type():
    result = parse_content_type(b"\xbe")

    assert result == ParsedContentType(
        media_type_code=0x3E,
        media_type_text=None,
        parameters=b"",
        is_general_form=False,
        consumed=1,
    )


def test_parse_text_constrained_media_type():
    result = parse_content_type(b"text/plain\x00")

    assert result.media_type_text == "text/plain"
    assert result.media_type_code is None
    assert result.is_general_form is False


def test_parse_numeric_general_media_type():
    result = parse_content_type(b"\x02\xbe\x01")

    assert result.media_type_code == 0x3E
    assert result.parameters == b"\x01"
    assert result.is_general_form is True
    assert result.consumed == 3


def test_parse_text_general_media_type():
    result = parse_content_type(b"\x0btext/plain\x00")

    assert result.media_type_text == "text/plain"
    assert result.is_general_form is True
    assert result.consumed == 12


def test_parse_long_value_length():
    media_type = b"a/" + b"b" * 28 + b"\x00"
    data = b"\x1f\x1f" + media_type

    result = parse_content_type(data)

    assert result.media_type_text == media_type[:-1].decode("ascii")
    assert result.is_general_form is True


def test_parse_content_type_with_offset():
    result = parse_content_type(b"\xff\xbe", offset=1)

    assert result.media_type_code == 0x3E
    assert result.consumed == 1


def test_reject_missing_content_type():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"")


def test_reject_invalid_offset():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\xbe", offset=2)


def test_reject_truncated_general_value():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x05\xbe")


def test_reject_empty_general_value():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x00")


def test_reject_truncated_long_value_length():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x1f")


def test_reject_unterminated_text_media_type():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"text/plain")


def test_reject_non_ascii_media_type():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"text/\xff\x00")


def test_reject_invalid_text_media_type():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"invalid-type\x00")


def test_parse_long_integer_media_type():
    result = parse_content_type(b"\x03\x02\x01\x00")

    assert result.media_type_code == 256
    assert result.media_type_text is None
    assert result.is_general_form is True
    assert result.consumed == 4


def test_reject_truncated_long_integer():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x02\x02\x01")


def test_reject_long_integer_with_leading_zero():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x03\x02\x00\x80")


def test_reject_long_integer_when_short_integer_is_sufficient():
    with pytest.raises(WSPHeaderParseError):
        parse_content_type(b"\x02\x01\x7f")
