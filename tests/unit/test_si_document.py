import pytest

from security.parsers.si_parser import SIParseError, parse_si_document
from security.parsers.wbxml import ParsedWBXMLHeader


def parse_tokens(tokens):
    header = ParsedWBXMLHeader(
        version=2,
        public_identifier=5,
        public_identifier_index=None,
        charset=106,
        string_table=b"",
        token_data=tokens,
        consumed=0,
    )
    return parse_si_document(header)


def test_parse_minimal_si_without_href():
    parsed = parse_tokens(bytes.fromhex("45 c6 01 01 01"))

    assert parsed.indication_attributes == ()
    assert parsed.indication_text == b""
    assert parsed.items == ()


def test_parse_indication_text():
    parsed = parse_tokens(bytes.fromhex("45 c6 01 03 68 65 6c 6c 6f 00 01 01"))

    assert parsed.indication_text == b"hello"


def test_parse_info_with_item_and_required_class():
    parsed = parse_tokens(
        bytes.fromhex(
            "45 c6 01 01 47 c8 12 03 6e 65 77 73 00 01 03 55 70 64 61 74 65 00 01 01 01"
        )
    )

    assert len(parsed.items) == 1
    assert parsed.items[0].attributes[0].name == "class"
    assert parsed.items[0].attributes[0].value == b"news"
    assert parsed.items[0].text == b"Update"


def test_reject_si_without_indication():
    with pytest.raises(SIParseError, match="indication"):
        parse_tokens(bytes.fromhex("45 01"))


def test_reject_item_without_class():
    with pytest.raises(SIParseError, match="class"):
        parse_tokens(bytes.fromhex("45 c6 01 01 47 c8 01 01 01 01"))


def test_reject_empty_info():
    with pytest.raises(SIParseError, match="one or more"):
        parse_tokens(bytes.fromhex("45 c6 01 01 47 01 01"))


def test_reject_unexpected_child_element():
    with pytest.raises(SIParseError, match="Unexpected"):
        parse_tokens(bytes.fromhex("45 c6 01 01 49 01 01"))


def test_reject_trailing_data():
    with pytest.raises(SIParseError, match="Trailing"):
        parse_tokens(bytes.fromhex("45 c6 01 01 01 01"))
