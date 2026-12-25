import pytest

from security.parsers.wbxml import (
    WBXMLParseError,
    parse_wbxml_header,
)


def test_parse_minimal_wbxml_header():
    parsed = parse_wbxml_header(b"\x03\x05\x6a\x00")

    assert parsed.version == 3
    assert parsed.public_identifier == 5
    assert parsed.public_identifier_index is None
    assert parsed.charset == 106
    assert parsed.string_table == b""
    assert parsed.token_data == b""


def test_parse_wbxml_header_preserves_token_data():
    parsed = parse_wbxml_header(b"\x03\x05\x6a\x00\x45\x01")

    assert parsed.token_data == b"\x45\x01"
    assert parsed.consumed == 4


def test_parse_literal_public_identifier_index():
    parsed = parse_wbxml_header(b"\x03\x00\x00\x6a\x01X")

    assert parsed.public_identifier is None
    assert parsed.public_identifier_index == 0
    assert parsed.string_table == b"X"


def test_reject_public_identifier_index_outside_string_table():
    with pytest.raises(WBXMLParseError, match="index"):
        parse_wbxml_header(b"\x03\x00\x01\x6a\x01X")


def test_reject_truncated_header():
    with pytest.raises(WBXMLParseError):
        parse_wbxml_header(b"\x03\x05")


def test_reject_truncated_string_table():
    with pytest.raises(WBXMLParseError, match="string table"):
        parse_wbxml_header(b"\x03\x05\x6a\x03X")


def test_reject_oversized_string_table():
    with pytest.raises(WBXMLParseError, match="size limit"):
        parse_wbxml_header(b"\x03\x05\x6a\x84\x80\x01")


def test_reject_non_minimal_integer():
    with pytest.raises(WBXMLParseError, match="Non-minimal"):
        parse_wbxml_header(b"\x03\x80\x05\x6a\x00")


def test_reject_truncated_multibyte_integer():
    with pytest.raises(WBXMLParseError, match="Truncated"):
        parse_wbxml_header(b"\x03\x81")


def test_reject_non_bytes_input():
    with pytest.raises(WBXMLParseError, match="bytes"):
        parse_wbxml_header("not bytes")


def make_wbxml_header(token_data):
    return parse_wbxml_header(b"\x03\x05\x6a\x00" + token_data)


def test_inspect_simple_wbxml_element():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x05"))

    assert result.complete is True
    assert result.token_count == 1
    assert result.maximum_depth == 1


def test_inspect_nested_wbxml_elements():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x05\x01"))

    assert result.complete is True
    assert result.maximum_depth == 2


def test_reject_empty_wbxml_token_stream():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="no root"):
        inspect_wbxml_token_stream(make_wbxml_header(b""))


def test_reject_unexpected_end_token():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="Unexpected"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x01"))


def test_reject_unterminated_element():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="Unterminated"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x05"))


def test_reject_invalid_string_table_reference():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="string-table reference"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x04\x00"))


def test_reject_truncated_opaque_data():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="opaque"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\xc3\x04AB\x01"))


def test_reject_wbxml_nesting_beyond_limit():
    from security.parsers.wbxml import (
        MAX_WBXML_NESTING_DEPTH,
        inspect_wbxml_token_stream,
    )

    token_data = b"\x45" * (MAX_WBXML_NESTING_DEPTH + 1)
    token_data += b"\x05" + b"\x01" * (MAX_WBXML_NESTING_DEPTH + 1)

    with pytest.raises(WBXMLParseError, match="nesting depth"):
        inspect_wbxml_token_stream(make_wbxml_header(token_data))


def test_inspect_switch_page_inside_element_content():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x00\x01\x05\x01"))

    assert result.complete is True
    assert result.token_count == 4
    assert result.maximum_depth == 2


def test_inspect_inline_string_inside_element_content():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x03hello\x00\x01"))

    assert result.complete is True
    assert result.token_count == 3


def test_reject_global_token_outside_root():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="outside the root"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x00\x01\x05"))


def test_reject_truncated_switch_page_argument():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="code-page switch"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x00"))


def test_reject_truncated_entity_argument():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="Truncated"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x02\x81"))


def test_reject_unterminated_inline_string():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="Unterminated"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x03hello"))


def test_reject_string_table_reference_outside_table():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="outside the string table"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x83\x00\x01"))


def test_inspect_valid_opaque_data():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x45\xc3\x02AB\x01"))

    assert result.complete is True
    assert result.token_count == 3


def test_inspect_extension_tokens():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    result = inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x80\x00\xc0\x01"))

    assert result.complete is True
    assert result.token_count == 4


def test_reject_multiple_root_elements():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="Multiple top-level"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x05\x06"))


def test_reject_element_attributes_without_vocabulary_inspection():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="attributes require"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x85"))


def test_reject_processing_instruction():
    from security.parsers.wbxml import inspect_wbxml_token_stream

    with pytest.raises(WBXMLParseError, match="processing instructions"):
        inspect_wbxml_token_stream(make_wbxml_header(b"\x43"))


def test_reject_token_count_over_limit(monkeypatch):
    from security.parsers import wbxml

    monkeypatch.setattr(wbxml, "MAX_WBXML_TOKEN_COUNT", 1)

    with pytest.raises(WBXMLParseError, match="token count"):
        wbxml.inspect_wbxml_token_stream(make_wbxml_header(b"\x45\x01"))
