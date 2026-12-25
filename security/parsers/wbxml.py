"""Bounded parser for the WBXML document header."""

from dataclasses import dataclass


class WBXMLParseError(ValueError):
    """Raised when a WBXML document header is malformed."""


MAX_WBXML_STRING_TABLE_SIZE = 65536
MAX_WBXML_TOKEN_COUNT = 100000
MAX_WBXML_NESTING_DEPTH = 64
MAX_WBXML_INLINE_STRING_SIZE = 65536


@dataclass(frozen=True)
class WBXMLTokenInspection:
    token_count: int
    maximum_depth: int
    complete: bool


@dataclass(frozen=True)
class ParsedWBXMLHeader:
    version: int
    public_identifier: int | None
    public_identifier_index: int | None
    charset: int
    string_table: bytes
    token_data: bytes
    consumed: int


def _read_mb_uint32(data: bytes, offset: int) -> tuple[int, int]:
    if offset < 0 or offset >= len(data):
        raise WBXMLParseError("Truncated WBXML multi-byte integer.")

    value = 0
    start = offset

    for _ in range(5):
        if offset >= len(data):
            raise WBXMLParseError("Truncated WBXML multi-byte integer.")

        octet = data[offset]
        offset += 1

        if value > 0xFFFFFFFF >> 7:
            raise WBXMLParseError("WBXML multi-byte integer overflow.")

        value = (value << 7) | (octet & 0x7F)

        if value > 0xFFFFFFFF:
            raise WBXMLParseError("WBXML multi-byte integer overflow.")

        if not octet & 0x80:
            if offset - start > 1 and data[start] == 0x80:
                raise WBXMLParseError("Non-minimal WBXML multi-byte integer.")
            return value, offset

    raise WBXMLParseError("WBXML multi-byte integer exceeds five octets.")


def parse_wbxml_header(data: bytes) -> ParsedWBXMLHeader:
    """Parse the WBXML header and preserve the remaining token stream."""

    if not isinstance(data, bytes):
        raise WBXMLParseError("WBXML input must be bytes.")

    if not data:
        raise WBXMLParseError("WBXML document is empty.")

    version = data[0]
    offset = 1

    public_identifier, offset = _read_mb_uint32(data, offset)
    public_identifier_index = None

    if public_identifier == 0:
        public_identifier_index, offset = _read_mb_uint32(data, offset)

    charset, offset = _read_mb_uint32(data, offset)
    string_table_length, offset = _read_mb_uint32(data, offset)

    if string_table_length > MAX_WBXML_STRING_TABLE_SIZE:
        raise WBXMLParseError("WBXML string table exceeds the size limit.")

    end = offset + string_table_length

    if end > len(data):
        raise WBXMLParseError("WBXML string table exceeds available data.")

    string_table = data[offset:end]

    if public_identifier_index is not None and public_identifier_index >= len(
        string_table
    ):
        raise WBXMLParseError(
            "WBXML public identifier index is outside the string table."
        )

    return ParsedWBXMLHeader(
        version=version,
        public_identifier=(public_identifier if public_identifier != 0 else None),
        public_identifier_index=public_identifier_index,
        charset=charset,
        string_table=string_table,
        token_data=data[end:],
        consumed=end,
    )


def inspect_wbxml_token_stream(
    header: ParsedWBXMLHeader,
) -> WBXMLTokenInspection:
    """Conservatively validate WBXML global tokens and element boundaries."""

    data = header.token_data
    table = header.string_table
    offset = 0
    token_count = 0
    maximum_depth = 0
    roots = 0

    def count_token() -> None:
        nonlocal token_count
        token_count += 1
        if token_count > MAX_WBXML_TOKEN_COUNT:
            raise WBXMLParseError("WBXML token count exceeds the size limit.")

    def read_integer() -> int:
        nonlocal offset
        value, offset = _read_mb_uint32(data, offset)
        return value

    def check_string_reference(index: int) -> None:
        if index >= len(table):
            raise WBXMLParseError(
                "WBXML string-table reference is outside the string table."
            )
        if b"\x00" not in table[index:]:
            raise WBXMLParseError("WBXML string-table reference has no terminator.")

    def read_inline_string() -> None:
        nonlocal offset
        end = data.find(b"\x00", offset)
        if end < 0:
            raise WBXMLParseError("Unterminated WBXML inline string.")
        if end - offset > MAX_WBXML_INLINE_STRING_SIZE:
            raise WBXMLParseError("WBXML inline string exceeds the size limit.")
        offset = end + 1

    def read_global(token: int) -> bool:
        nonlocal offset

        global_tokens = {
            0x00,
            0x02,
            0x03,
            0x40,
            0x41,
            0x42,
            0x80,
            0x81,
            0x82,
            0x83,
            0xC0,
            0xC1,
            0xC2,
            0xC3,
        }
        if token not in global_tokens:
            return False

        # Consume the global token before reading its arguments.
        offset += 1

        if token == 0x00:  # SWITCH_PAGE: one raw octet
            if offset >= len(data):
                raise WBXMLParseError("Truncated WBXML code-page switch.")
            offset += 1
        elif token == 0x02:  # ENTITY
            codepoint = read_integer()
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise WBXMLParseError("Invalid WBXML entity code point.")
        elif token == 0x03 or token in (0x40, 0x41, 0x42):
            read_inline_string()
        elif token in (0x80, 0x81, 0x82):  # EXT_T
            read_integer()
        elif token == 0x83:  # STR_T
            check_string_reference(read_integer())
        elif token == 0xC3:  # OPAQUE
            length = read_integer()
            if length > len(data) - offset:
                raise WBXMLParseError("Truncated WBXML opaque data.")
            offset += length

        count_token()
        return True

    def parse_element(depth: int) -> None:
        nonlocal offset, maximum_depth

        if depth > MAX_WBXML_NESTING_DEPTH:
            raise WBXMLParseError("WBXML nesting depth exceeds the size limit.")
        if offset >= len(data):
            raise WBXMLParseError("Truncated WBXML element.")

        maximum_depth = max(maximum_depth, depth)
        token = data[offset]
        offset += 1
        count_token()

        if token in (0x04, 0x44, 0x84, 0xC4):
            check_string_reference(read_integer())
        elif (token & 0x3F) < 0x05:
            raise WBXMLParseError("Invalid WBXML tag token.")

        if token & 0x80:
            raise WBXMLParseError(
                "WBXML attributes require vocabulary-specific inspection."
            )

        if token & 0x40:
            parse_content(depth)

    def parse_content(depth: int) -> None:
        nonlocal offset

        while offset < len(data):
            token = data[offset]

            if token == 0x01:  # END
                offset += 1
                count_token()
                return

            if read_global(token):
                continue

            parse_element(depth + 1)

        raise WBXMLParseError("Unterminated WBXML element content.")

    while offset < len(data):
        token = data[offset]

        if token == 0x01:
            raise WBXMLParseError("Unexpected WBXML END token.")

        if token == 0x43:  # PI
            raise WBXMLParseError(
                "WBXML processing instructions require attribute inspection."
            )

        if token in {
            0x00,
            0x02,
            0x03,
            0x40,
            0x41,
            0x42,
            0x80,
            0x81,
            0x82,
            0x83,
            0xC0,
            0xC1,
            0xC2,
            0xC3,
        }:
            raise WBXMLParseError(
                "WBXML global token appears outside the root element."
            )

        roots += 1
        if roots > 1:
            raise WBXMLParseError("Multiple top-level WBXML elements.")

        parse_element(1)

    if roots != 1:
        raise WBXMLParseError("WBXML document has no root element.")

    return WBXMLTokenInspection(
        token_count=token_count,
        maximum_depth=maximum_depth,
        complete=True,
    )
