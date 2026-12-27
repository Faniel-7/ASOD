import pytest

from security.parsers.si_parser import (
    SIParseError,
    parse_si_attribute_list,
)


def test_parse_action_attribute():
    attributes, offset = parse_si_attribute_list(
        b"\x07\x01",
        0,
        b"",
    )

    assert attributes[0].name == "action"
    assert attributes[0].value == b"signal-medium"
    assert offset == 2


def test_parse_href_attribute_with_inline_string():
    attributes, _ = parse_si_attribute_list(
        b"\x0d\x03example\x00\x01",
        0,
        b"",
    )

    assert attributes[0].name == "href"
    assert attributes[0].value == b"http://www.example"


def test_parse_href_attribute_value_token():
    attributes, _ = parse_si_attribute_list(
        b"\x0b\x03site\x00\x85\x01",
        0,
        b"",
    )

    assert attributes[0].value == b"site.com/"


def test_parse_class_prefix():
    attributes, _ = parse_si_attribute_list(
        b"\x12\xb0\x01",
        0,
        b"",
    )

    assert attributes[0].name == "class"
    assert attributes[0].class_prefix_token == 0xB0


def test_parse_created_opaque_date():
    attributes, _ = parse_si_attribute_list(
        bytes.fromhex("0a c3 07 19 99 06 25 15 23 15 01"),
        0,
        b"",
    )

    assert attributes[0].name == "created"
    assert attributes[0].opaque_value == bytes.fromhex("19 99 06 25 15 23 15")


def test_reject_duplicate_attributes():
    with pytest.raises(SIParseError, match="Duplicate"):
        parse_si_attribute_list(
            b"\x0b\x03a\x00\x0b\x03b\x00\x01",
            0,
            b"",
        )


def test_reject_invalid_action():
    with pytest.raises(SIParseError, match="action"):
        parse_si_attribute_list(
            b"\x07\x03invalid\x00\x01",
            0,
            b"",
        )


def test_reject_opaque_value_on_href():
    with pytest.raises(SIParseError, match="OPAQUE"):
        parse_si_attribute_list(
            b"\x0b\xc3\x01X\x01",
            0,
            b"",
        )


def test_reject_invalid_packed_date_digit():
    with pytest.raises(SIParseError, match="date digit"):
        parse_si_attribute_list(
            bytes.fromhex("0a c3 01 fa 01"),
            0,
            b"",
        )


def test_reject_unterminated_attribute_list():
    with pytest.raises(SIParseError, match="Unterminated"):
        parse_si_attribute_list(
            b"\x0b\x03value\x00",
            0,
            b"",
        )


def test_parse_created_date_with_omitted_trailing_zero_pairs():
    attributes, _ = parse_si_attribute_list(
        bytes.fromhex("0a c3 04 20 00 01 01 01"),
        0,
        b"",
    )

    assert attributes[0].opaque_value == bytes.fromhex("20 00 01 01")


@pytest.mark.parametrize(
    "date_bytes",
    [
        bytes.fromhex("19 99 02 30 12"),
        bytes.fromhex("19 99 13 01"),
        bytes.fromhex("19 99 01 01 24"),
        bytes.fromhex("19 99 01 01 12 60"),
        bytes.fromhex("19 99 01 01 12 30 60"),
        bytes.fromhex("19 99 01 01 00 00"),
    ],
)
def test_reject_invalid_si_datetime(date_bytes):
    encoded = b"\\x0a\\xc3" + bytes([len(date_bytes)]) + date_bytes + b"\\x01"

    with pytest.raises(SIParseError):
        parse_si_attribute_list(encoded, 0, b"")


def test_reject_invalid_utf8_in_inline_attribute():
    with pytest.raises(SIParseError, match="UTF-8"):
        parse_si_attribute_list(bytes([0x0B, 0x03, 0xFF, 0x00, 0x01]), 0, b"")


def test_reject_invalid_utf8_in_string_table_attribute():
    with pytest.raises(SIParseError, match="UTF-8"):
        parse_si_attribute_list(bytes([0x0B, 0x83, 0x00, 0x01]), 0, bytes([0xFF, 0x00]))


@pytest.mark.parametrize(
    "class_value",
    [
        b"news category",
        b"news/category",
        b"news@category",
    ],
)
def test_reject_invalid_si_class_nmtoken(class_value):
    if not class_value:
        return

    encoded = bytes([0x12, 0x03]) + class_value + bytes([0x00, 0x01])

    with pytest.raises(SIParseError, match="NMTOKEN"):
        parse_si_attribute_list(encoded, 0, b"")


@pytest.mark.parametrize(
    "class_value",
    [
        b"news",
        b"123news",
        b"-news",
        b".news",
        b"news:updates",
        "café".encode(),
    ],
)
def test_accept_valid_si_class_nmtoken(class_value):
    encoded = bytes([0x12, 0x03]) + class_value + bytes([0x00, 0x01])

    attributes, _ = parse_si_attribute_list(encoded, 0, b"")

    assert attributes[0].value == class_value


@pytest.mark.parametrize(
    "href",
    [
        b"",
        b"../updates/today",
        b"https://example.com/updates",
        b"mailto:alerts@example.com",
        b"https://example.com/a%20b",
    ],
)
def test_accept_valid_si_href(href):
    encoded = bytes([0x0B, 0x03]) + href + bytes([0x00, 0x01])
    attributes, _ = parse_si_attribute_list(encoded, 0, b"")
    assert attributes[0].value == href


@pytest.mark.parametrize(
    "href",
    [
        b"https://example.com/a b",
        b"https://example.com/%",
        b"https://example.com/%2",
        b"https://example.com/%GG",
        b"https://example.com/<bad>",
        b"https://example.com/\\\\path",
    ],
)
def test_reject_invalid_si_href(href):
    encoded = bytes([0x0B, 0x03]) + href + bytes([0x00, 0x01])
    with pytest.raises(SIParseError, match="href URI|percent escape"):
        parse_si_attribute_list(encoded, 0, b"")
