import pytest

from security.parsers.wsp_header_fields import ParsedWSPHeaderField
from security.parsers.wsp_header_semantics import (
    WSPHeaderSemanticParseError,
    validate_wsp_header_semantics,
)


def make_content_length(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x0D,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Content-Length",
    )


def test_accept_valid_short_integer_content_length():
    validate_wsp_header_semantics(make_content_length(b"\x85"))


def test_accept_valid_long_integer_content_length():
    validate_wsp_header_semantics(make_content_length(b"\x02\x01\x00"))


def test_reject_missing_content_length_value():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_length(b""))


def test_reject_truncated_content_length_integer():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_length(b"\x02\x01"))


def test_reject_trailing_content_length_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_length(b"\x85\x86"))


def test_leave_other_header_codes_uninterpreted():
    field = ParsedWSPHeaderField(
        field_code=0x0E,
        code_page=1,
        name=None,
        raw_value=b"\x00",
    )
    validate_wsp_header_semantics(field)


def test_leave_other_code_pages_uninterpreted():
    field = ParsedWSPHeaderField(
        field_code=0x0D,
        code_page=2,
        name=None,
        raw_value=b"\x00",
    )
    validate_wsp_header_semantics(field)


def test_accept_content_length_matching_body():
    validate_wsp_header_semantics(
        make_content_length(b"\x85"),
        body_length=5,
    )


def test_reject_content_length_mismatch():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(
            make_content_length(b"\x85"),
            body_length=4,
        )


def make_content_range(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x3E,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Content-Range",
    )


def test_accept_valid_content_range():
    validate_wsp_header_semantics(make_content_range(b"\x03\x00\x88\x01"))


def test_accept_content_range_with_unknown_entity_length():
    validate_wsp_header_semantics(make_content_range(b"\x02\x00\x80"))


def test_reject_truncated_content_range_first_position():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_range(b"\x01\x80"))


def test_reject_missing_content_range_entity_length():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_range(b"\x01\x00"))


def test_reject_truncated_content_range_entity_length():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_range(b"\x02\x00\x81"))


def test_reject_content_range_trailing_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_range(b"\x04\x00\x88\x01\x00"))


def make_content_md5(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x0F,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Content-MD5",
    )


def test_accept_valid_content_md5():
    validate_wsp_header_semantics(make_content_md5(b"\x10" + b"A" * 16))


def test_accept_extended_content_md5_value_length():
    validate_wsp_header_semantics(make_content_md5(b"\x1f\x10" + b"A" * 16))


def test_reject_missing_content_md5():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_md5(b""))


def test_reject_short_content_md5_digest():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_md5(b"\x0f" + b"A" * 15))


def test_reject_long_content_md5_digest():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_md5(b"\x11" + b"A" * 17))


def test_reject_truncated_content_md5_value_length():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_md5(b"\x1f\x80"))


def make_content_location(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x0E,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Content-Location",
    )


def test_accept_valid_content_location():
    validate_wsp_header_semantics(
        make_content_location(b"https://example.test/item\x00")
    )


def test_accept_quoted_content_location_text():
    validate_wsp_header_semantics(make_content_location(b"\x7f\x80item\x00"))


def test_reject_content_location_without_terminator():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(
            make_content_location(b"https://example.test/item")
        )


def test_reject_content_location_with_unquoted_high_octet():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_location(b"\x80item\x00"))


def test_reject_content_location_with_unnecessary_quote_marker():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_location(b"\x7fitem\x00"))


def test_reject_content_location_with_trailing_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_location(b"/item\x00extra"))


def test_reject_content_location_with_control_character():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_content_location(b"/item\x01\x00"))


def make_content_base(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x0A,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Content-Base",
    )


def test_leave_deprecated_content_base_uninterpreted():
    field = make_content_base(b"legacy-content-base-value")
    validate_wsp_header_semantics(field)

    assert field.raw_value == b"legacy-content-base-value"


def make_date_header(
    field_code: int,
    value: bytes,
) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=field_code,
        code_page=1,
        name=None,
        raw_value=value,
    )


@pytest.mark.parametrize(
    "field_code",
    [0x12, 0x14, 0x17, 0x1B, 0x1D],
)
def test_accept_valid_date_value(field_code):
    validate_wsp_header_semantics(make_date_header(field_code, b"\x04\x35\x3f\x45\x11"))


@pytest.mark.parametrize(
    "field_code",
    [0x12, 0x14, 0x17, 0x1B, 0x1D],
)
def test_accept_single_octet_long_integer_date_value(field_code):
    validate_wsp_header_semantics(make_date_header(field_code, b"\x01\x05"))


@pytest.mark.parametrize(
    "field_code",
    [0x12, 0x14, 0x17, 0x1B, 0x1D],
)
@pytest.mark.parametrize(
    "value",
    [
        b"",
        b"\x00",
        b"\x02\x01",
        b"\x02\x00\x80",
        b"\x85",
        b"\x01\x05\x00",
    ],
)
def test_reject_invalid_date_value(field_code, value):
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_date_header(field_code, value))


def make_etag(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x13,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="ETag",
    )


def test_accept_valid_etag():
    validate_wsp_header_semantics(make_etag(b"tag-123\x00"))


def test_accept_quoted_etag_text():
    validate_wsp_header_semantics(make_etag(b"\x7f\x80tag\x00"))


def test_reject_etag_without_terminator():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_etag(b"tag-123"))


def test_reject_etag_with_unquoted_high_octet():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_etag(b"\x80tag\x00"))


def test_reject_etag_with_unnecessary_quote_marker():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_etag(b"\x7ftag\x00"))


def test_reject_etag_with_trailing_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_etag(b"tag\x00extra"))


def make_host(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x16,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Host",
    )


def test_accept_valid_host():
    validate_wsp_header_semantics(make_host(b"example.com\x00"))


def test_accept_quoted_host_text():
    validate_wsp_header_semantics(make_host(b"\x7f\x80host\x00"))


def test_reject_host_without_terminator():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_host(b"example.com"))


def test_reject_host_with_unquoted_high_octet():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_host(b"\x80host\x00"))


def test_reject_host_with_unnecessary_quote_marker():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_host(b"\x7fhost\x00"))


def test_reject_host_with_trailing_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_host(b"example.com\x00extra"))


def test_reject_host_with_control_character():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_host(b"host\x01\x00"))


def test_reject_etag_with_control_character():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_etag(b"tag\x01\x00"))


def make_location(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x1C,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="Location",
    )


def test_accept_valid_location():
    validate_wsp_header_semantics(
        make_location(b"https://example.test/path" + bytes([0]))
    )


def test_accept_quoted_location():
    value = bytes([0x7F, 0x80]) + b"host" + bytes([0])
    validate_wsp_header_semantics(make_location(value))


def test_reject_location_without_terminator():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_location(b"example.test"))


def test_reject_location_with_unquoted_high_octet():
    value = bytes([0x80]) + b"host" + bytes([0])
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_location(value))


def test_reject_location_with_unnecessary_quote():
    value = bytes([0x7F]) + b"host" + bytes([0])
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_location(value))


def test_reject_location_with_trailing_bytes():
    value = b"example.test" + bytes([0]) + b"extra"
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_location(value))


def test_reject_location_with_control_character():
    value = b"host" + bytes([1, 0])
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_location(value))


def make_from(value: bytes) -> ParsedWSPHeaderField:
    return ParsedWSPHeaderField(
        field_code=0x15,
        code_page=1,
        name=None,
        raw_value=value,
        registered_name="From",
    )


@pytest.mark.parametrize(
    "address",
    [
        b"alice@example.com",
        b"user.name+tag@example.co.uk",
        b"a_b@example.org",
    ],
)
def test_accept_valid_from_address(address):
    validate_wsp_header_semantics(make_from(address + b"\x00"))


@pytest.mark.parametrize(
    "address",
    [
        b"",
        b"alice",
        b"@example.com",
        b"alice@",
        b"alice@@example.com",
        b".alice@example.com",
        b"alice..smith@example.com",
        b"alice@-example.com",
        b"alice@example-.com",
        b"alice@example..com",
        b"alice name@example.com",
    ],
)
def test_reject_invalid_from_address(address):
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_from(address + b"\x00"))


def test_reject_from_without_terminator():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_from(b"alice@example.com"))


def test_reject_from_with_trailing_bytes():
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(make_from(b"alice@example.com\x00extra"))


@pytest.mark.parametrize(
    "value",
    [
        b"urn:example:application\x00",
        b"browser\x00",
        b"\x85",
        b"\x02\x01\x00",
    ],
)
def test_accept_valid_x_wap_application_id(value):
    field = ParsedWSPHeaderField(
        field_code=0x2F,
        code_page=1,
        name=None,
        raw_value=value,
    )
    validate_wsp_header_semantics(field)


@pytest.mark.parametrize(
    "value",
    [
        b"",
        b"\x02\x01",
        b"\x80bad\x00",
        b"application\x00extra",
    ],
)
def test_reject_invalid_x_wap_application_id(value):
    field = ParsedWSPHeaderField(
        field_code=0x2F,
        code_page=1,
        name=None,
        raw_value=value,
    )
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(field)


@pytest.mark.parametrize("field_code", [0x30, 0x31])
def test_accept_valid_wap_uri_headers(field_code):
    field = ParsedWSPHeaderField(
        field_code=field_code,
        code_page=1,
        name=None,
        raw_value=b"https://example.test/resource\x00",
    )
    validate_wsp_header_semantics(field)


@pytest.mark.parametrize(
    "value",
    [
        b"",
        b"https://example.test/resource",
        b"\x80invalid\x00",
        b"\x7ftext\x00",
        b"/resource\x00extra",
        b"\x00",
    ],
)
@pytest.mark.parametrize("field_code", [0x30, 0x31])
def test_reject_invalid_wap_uri_headers(field_code, value):
    field = ParsedWSPHeaderField(
        field_code=field_code,
        code_page=1,
        name=None,
        raw_value=value,
    )
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(field)


def test_accept_valid_x_wap_tod():
    field = ParsedWSPHeaderField(
        field_code=0x3F,
        code_page=1,
        name=None,
        raw_value=b"\x04\x35\x3f\x45\x11",
    )
    validate_wsp_header_semantics(field)


@pytest.mark.parametrize("value", [b"", b"\x02\x01", b"\x01\x05\x00"])
def test_reject_invalid_x_wap_tod(value):
    field = ParsedWSPHeaderField(
        field_code=0x3F,
        code_page=1,
        name=None,
        raw_value=value,
    )
    with pytest.raises(WSPHeaderSemanticParseError):
        validate_wsp_header_semantics(field)
