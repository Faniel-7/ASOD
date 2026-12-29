import pytest

from security.parsers.wsp_parameters import (
    WSPParameterParseError,
    parse_wsp_parameters,
)


def test_parse_typed_short_integer():
    result = parse_wsp_parameters(b"\x88\x85")

    assert len(result) == 1
    assert result[0].token == 0x08
    assert result[0].value == 5
    assert result[0].value_kind == "short_integer"
    assert result[0].is_typed is True


def test_parse_typed_integer():
    result = parse_wsp_parameters(b"\x81\x85")

    assert result[0].token == 0x01
    assert result[0].value == 5
    assert result[0].value_kind == "integer"


def test_parse_typed_long_integer():
    result = parse_wsp_parameters(b"\x81\x02\x01\x00")

    assert result[0].value == 256
    assert result[0].value_kind == "integer"


def test_parse_typed_text_fallback():
    result = parse_wsp_parameters(b"\x81name\x00")

    assert result[0].token == 0x01
    assert result[0].value == b"name"
    assert result[0].value_kind == "token_text"


def test_parse_typed_no_value():
    result = parse_wsp_parameters(b"\x81\x00")

    assert result[0].value is None
    assert result[0].value_kind == "no_value"


def test_parse_q_value():
    result = parse_wsp_parameters(b"\x80\x01")

    assert result[0].token == 0x00
    assert result[0].value == 1
    assert result[0].value_kind == "q_value"


def test_parse_text_parameter():
    result = parse_wsp_parameters(b"\x92abc\x00")

    assert result[0].token == 0x12
    assert result[0].value == b"abc"
    assert result[0].value_kind == "token_text"


def test_parse_quoted_text_parameter():
    result = parse_wsp_parameters(b'\x92"hello world\x00')

    assert result[0].value == b"hello world"
    assert result[0].value_kind == "quoted_text"


def test_parse_text_string_parameter():
    result = parse_wsp_parameters(b"\x85charset\x00")

    assert result[0].token == 0x05
    assert result[0].value == b"charset"
    assert result[0].value_kind == "text_string"


def test_parse_version_parameter():
    result = parse_wsp_parameters(b"\x82\x81")

    assert result[0].token == 0x02
    assert result[0].value == 1
    assert result[0].value_kind == "short_integer"


def test_parse_field_name_parameter():
    result = parse_wsp_parameters(b"\x87content-type\x00")

    assert result[0].token == 0x07
    assert result[0].value == b"content-type"
    assert result[0].value_kind == "token_text"


def test_parse_untyped_integer_parameter():
    result = parse_wsp_parameters(b"level\x00\x85")

    assert result[0].name == "level"
    assert result[0].value == 5
    assert result[0].is_typed is False


def test_parse_untyped_text_parameter():
    result = parse_wsp_parameters(b"mode\x00fast\x00")

    assert result[0].name == "mode"
    assert result[0].value == b"fast"
    assert result[0].value_kind == "token_text"


def test_parse_multiple_parameters():
    result = parse_wsp_parameters(b"\x88\x85\x81\x86")

    assert len(result) == 2
    assert result[0].value == 5
    assert result[1].value == 6


def test_parameter_consumed_length():
    result = parse_wsp_parameters(b"\x88\x85")

    assert result[0].consumed == 2


def test_empty_parameter_data():
    assert parse_wsp_parameters(b"") == ()


def test_reject_non_bytes_input():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters("invalid")


def test_reject_unsupported_parameter_token():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(b"\x9e\x85")


def test_reject_truncated_long_integer():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(b"\x81\x02\x01")


def test_reject_unterminated_text_string():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(b"\x85charset")


def test_reject_unterminated_parameter_name():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(b"level")


def test_reject_empty_parameter_name():
    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(b"\x00\x85")


def test_parse_no_value_text_parameter():
    result = parse_wsp_parameters(b"\x92\x00")

    assert result[0].value is None
    assert result[0].value_kind == "no_value"




def test_parse_maximum_q_value():
    result = parse_wsp_parameters(b"\x80\x88\x4b")

    assert result[0].value == 1099
    assert result[0].value_kind == "q_value"


def test_reject_q_value_above_maximum():
    result = b"\x80\x88\x4c"

    with pytest.raises(WSPParameterParseError):
        parse_wsp_parameters(result)


def test_parse_constrained_extension_media():
    result = parse_wsp_parameters(b"\x89application/example\x00")

    assert result[0].value == b"application/example"
    assert result[0].value_kind == "extension_media"
