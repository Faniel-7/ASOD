import pytest

from security.parsers.wsp_content_type import (
    WSPContentTypeParseError,
    parse_wsp_content_type,
)


def test_parse_numeric_content_type_without_parameters():
    result = parse_wsp_content_type(b"\xAE")

    assert result.media_type_code == 46
    assert result.media_type_text is None
    assert result.parameters == ()
    assert result.is_general_form is False
    assert result.consumed == 1


def test_parse_text_content_type_without_parameters():
    result = parse_wsp_content_type(
        b"application/vnd.test\x00"
    )

    assert result.media_type_code is None
    assert result.media_type_text == "application/vnd.test"
    assert result.parameters == ()
    assert result.is_general_form is False


def test_parse_general_content_type_with_parameter():
    result = parse_wsp_content_type(
        b"\x03\xAE\x81\x81"
    )

    assert result.media_type_code == 46
    assert len(result.parameters) == 1

    parameter = result.parameters[0]

    assert parameter.token == 1
    assert parameter.value == 1
    assert parameter.value_kind == "integer"
    assert parameter.is_typed is True


def test_parse_general_content_type_with_multiple_parameters():
    result = parse_wsp_content_type(
        b"\x05\xAE\x81\x81\x92\x00"
    )

    assert len(result.parameters) == 2
    assert result.parameters[0].token == 1
    assert result.parameters[0].value == 1
    assert result.parameters[1].token == 0x12
    assert result.parameters[1].value is None


def test_parse_content_type_with_offset():
    result = parse_wsp_content_type(
        b"\xFF\xAE",
        offset=1,
    )

    assert result.media_type_code == 46
    assert result.consumed == 1


def test_reject_invalid_content_type():
    with pytest.raises(WSPContentTypeParseError):
        parse_wsp_content_type(b"")


def test_reject_invalid_parameter():
    with pytest.raises(WSPContentTypeParseError):
        parse_wsp_content_type(b"\x02\xAE\x81")


def test_reject_non_bytes_input():
    with pytest.raises(WSPContentTypeParseError):
        parse_wsp_content_type("not bytes")
