"""Bounded decoder for WAP Service Indication WBXML attributes."""

from dataclasses import dataclass

from security.parsers.si_vocabulary import (
    is_si_class_value_prefix,
    lookup_si_attribute_start,
    lookup_si_attribute_value,
)
from security.parsers.wbxml import (
    MAX_WBXML_INLINE_STRING_SIZE,
    MAX_WBXML_NESTING_DEPTH,
    MAX_WBXML_TOKEN_COUNT,
    ParsedWBXMLHeader,
)

MAX_SI_ATTRIBUTE_VALUE_SIZE = 65536


class SIParseError(ValueError):
    """Raised when an SI attribute list is malformed."""


@dataclass(frozen=True)
class SIAttribute:
    name: str
    value: bytes
    opaque_value: bytes | None = None
    class_prefix_token: int | None = None


def _read_integer(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    start = offset

    for _ in range(5):
        if offset >= len(data):
            raise SIParseError("Truncated SI multi-byte integer.")

        octet = data[offset]
        offset += 1

        if value > 0xFFFFFFFF >> 7:
            raise SIParseError("SI multi-byte integer overflow.")

        value = (value << 7) | (octet & 0x7F)

        if value > 0xFFFFFFFF:
            raise SIParseError("SI multi-byte integer overflow.")

        if not octet & 0x80:
            if offset - start > 1 and data[start] == 0x80:
                raise SIParseError("Non-minimal SI multi-byte integer.")
            return value, offset

    raise SIParseError("SI multi-byte integer exceeds five octets.")


def _read_inline(data: bytes, offset: int) -> tuple[bytes, int]:
    end = data.find(b"\x00", offset)

    if end < 0:
        raise SIParseError("Unterminated SI inline string.")

    value = data[offset:end]

    if len(value) > MAX_SI_ATTRIBUTE_VALUE_SIZE:
        raise SIParseError("SI attribute value exceeds the size limit.")

    return value, end + 1


def _read_string_table(
    table: bytes,
    index: int,
) -> bytes:
    if index >= len(table):
        raise SIParseError("SI string-table reference is outside the table.")

    end = table.find(b"\x00", index)

    if end < 0:
        raise SIParseError("SI string-table reference has no terminator.")

    return table[index:end]


def _validate_packed_si_datetime(value: bytes) -> None:
    """Validate the compact UTC datetime representation defined by WAP SI."""
    if not 1 <= len(value) <= 7:
        raise SIParseError("Invalid packed SI date length.")

    if value[-1] == 0:
        raise SIParseError("SI date contains an untrimmed trailing zero pair.")

    digits = []

    for octet in value:
        high, low = octet >> 4, octet & 0x0F

        if high > 9 or low > 9:
            raise SIParseError("Invalid packed SI date digit.")

        digits.extend((high, low))

    digits.extend([0] * (14 - len(digits)))

    year = int("".join(map(str, digits[0:4])))
    month = int("".join(map(str, digits[4:6])))
    day = int("".join(map(str, digits[6:8])))
    hour = int("".join(map(str, digits[8:10])))
    minute = int("".join(map(str, digits[10:12])))
    second = int("".join(map(str, digits[12:14])))

    if not 1 <= month <= 12:
        raise SIParseError("Invalid SI date month.")

    leap_year = year % 400 == 0 or (year % 4 == 0 and year % 100 != 0)

    month_days = (
        31,
        29 if leap_year else 28,
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    )

    if not 1 <= day <= month_days[month - 1]:
        raise SIParseError("Invalid SI calendar day.")

    if hour > 23 or minute > 59 or second > 59:
        raise SIParseError("Invalid SI time.")


def parse_si_attribute_list(
    data: bytes,
    offset: int,
    string_table: bytes,
) -> tuple[tuple[SIAttribute, ...], int]:
    """Decode one SI attribute list, including its terminating END token."""

    attributes = []
    names = set()

    current_name = None
    current_value = bytearray()
    current_opaque = None
    current_class_prefix = None
    code_page = 0

    def finish_attribute() -> None:
        nonlocal current_name, current_value
        nonlocal current_opaque, current_class_prefix

        if current_name is None:
            return

        if current_name in names:
            raise SIParseError(f"Duplicate SI attribute: {current_name}")

        if current_name in ("created", "si-expires"):
            if current_opaque is None or current_value:
                raise SIParseError(f"SI {current_name} must use OPAQUE date encoding.")

        elif current_opaque is not None:
            raise SIParseError(f"OPAQUE encoding is not valid for SI {current_name}.")

        if (
            current_name == "class"
            and not current_value
            and current_class_prefix is None
        ):
            raise SIParseError("SI class attribute has no value.")

        if current_name == "action" and bytes(current_value) not in {
            b"signal-none",
            b"signal-low",
            b"signal-medium",
            b"signal-high",
            b"delete",
        }:
            raise SIParseError("Invalid SI action value.")

        attributes.append(
            SIAttribute(
                name=current_name,
                value=bytes(current_value),
                opaque_value=current_opaque,
                class_prefix_token=current_class_prefix,
            )
        )
        names.add(current_name)

        current_name = None
        current_value = bytearray()
        current_opaque = None
        current_class_prefix = None

    while offset < len(data):
        token = data[offset]
        offset += 1

        if token == 0x01:
            finish_attribute()
            return tuple(attributes), offset

        if token == 0x00:
            if offset >= len(data):
                raise SIParseError("Truncated SI code-page switch.")
            code_page = data[offset]
            offset += 1
            if code_page != 0:
                raise SIParseError("Uninspected SI attribute code page.")
            continue

        if token < 0x80:
            attribute_start = lookup_si_attribute_start(token)

            if attribute_start is not None:
                finish_attribute()
                current_name, prefix = attribute_start
                current_value.extend(prefix.encode("ascii"))
                continue

        if current_name is None:
            raise SIParseError("SI attribute value appears before an attribute.")

        if token in (0x03, 0x40, 0x41, 0x42):
            if token != 0x03:
                raise SIParseError("Unsupported SI extension string token.")
            value, offset = _read_inline(data, offset)
            current_value.extend(value)

        elif token == 0x83:
            index, offset = _read_integer(data, offset)
            current_value.extend(_read_string_table(string_table, index))

        elif token == 0x02:
            codepoint, offset = _read_integer(data, offset)
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise SIParseError("Invalid SI entity code point.")
            current_value.extend(chr(codepoint).encode("utf-8"))

        elif token == 0xC3:
            if current_name not in ("created", "si-expires"):
                raise SIParseError("Unexpected SI OPAQUE attribute value.")
            if current_opaque is not None:
                raise SIParseError("Duplicate SI OPAQUE value.")

            length, offset = _read_integer(data, offset)

            if length < 1 or length > 7:
                raise SIParseError("Invalid packed SI date length.")

            end = offset + length

            if end > len(data):
                raise SIParseError("Truncated SI OPAQUE date.")

            current_opaque = data[offset:end]
            offset = end

            _validate_packed_si_datetime(current_opaque)

        elif token in (0x80, 0x81, 0x82):
            raise SIParseError("Unsupported SI extension-table token.")

        elif token in (0xC0, 0xC1, 0xC2):
            raise SIParseError("Unsupported SI extension token.")

        elif token >= 0x80:
            value = lookup_si_attribute_value(token)

            if value is not None:
                current_value.extend(value.encode("ascii"))
            elif is_si_class_value_prefix(token):
                if current_name != "class":
                    raise SIParseError(
                        "Registered SI class prefix used on another attribute."
                    )
                if current_class_prefix is not None:
                    raise SIParseError("Multiple SI class prefixes.")
                current_class_prefix = token
            else:
                raise SIParseError("Unknown SI attribute value token.")

        else:
            raise SIParseError("Unknown SI attribute token.")

        if len(current_value) > MAX_SI_ATTRIBUTE_VALUE_SIZE:
            raise SIParseError("SI attribute value exceeds the size limit.")

    raise SIParseError("Unterminated SI attribute list.")


@dataclass(frozen=True)
class ParsedSIItem:
    attributes: tuple[SIAttribute, ...]
    text: bytes


@dataclass(frozen=True)
class ParsedSI:
    indication_attributes: tuple[SIAttribute, ...]
    indication_text: bytes
    items: tuple[ParsedSIItem, ...]


def parse_si_document(header: ParsedWBXMLHeader) -> ParsedSI:
    """Parse and validate the SI document structure and its text content."""
    data = header.token_data
    table = header.string_table
    offset = 0
    token_count = 0

    def count_token() -> None:
        nonlocal token_count
        token_count += 1
        if token_count > MAX_WBXML_TOKEN_COUNT:
            raise SIParseError("SI token count exceeds the size limit.")

    def read_inline() -> bytes:
        nonlocal offset
        end = data.find(b"\x00", offset)
        if end < 0:
            raise SIParseError("Unterminated SI inline text.")
        if end - offset > MAX_WBXML_INLINE_STRING_SIZE:
            raise SIParseError("SI inline text exceeds the size limit.")
        value = data[offset:end]
        offset = end + 1
        return value

    def read_text_content() -> bytes:
        nonlocal offset
        parts = bytearray()

        while offset < len(data):
            token = data[offset]
            offset += 1
            count_token()

            if token == 0x01:
                return bytes(parts)

            if token == 0x00:
                if offset >= len(data):
                    raise SIParseError("Truncated SI code-page switch.")
                page = data[offset]
                offset += 1
                if page != 0:
                    raise SIParseError("Uninspected SI tag code page.")
                continue

            if token == 0x03:
                parts.extend(read_inline())
            elif token == 0x83:
                index, offset = _read_integer(data, offset)
                parts.extend(_read_string_table(table, index))
            elif token == 0x02:
                codepoint, offset = _read_integer(data, offset)
                if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                    raise SIParseError("Invalid SI text entity.")
                parts.extend(chr(codepoint).encode("utf-8"))
            else:
                raise SIParseError("Non-text token found in SI PCDATA.")

            if len(parts) > MAX_WBXML_INLINE_STRING_SIZE:
                raise SIParseError("SI text content exceeds the size limit.")

        raise SIParseError("Unterminated SI text element.")

    def read_element(expected_tag: int, depth: int) -> tuple[bool, bool]:
        nonlocal offset

        if depth > MAX_WBXML_NESTING_DEPTH:
            raise SIParseError("SI nesting depth exceeds the size limit.")
        if offset >= len(data):
            raise SIParseError("Truncated SI element.")

        token = data[offset]
        offset += 1
        count_token()

        if token & 0x3F != expected_tag:
            raise SIParseError("Unexpected SI element.")

        if expected_tag < 0x05 or expected_tag > 0x08:
            raise SIParseError("Unknown SI element.")

        return bool(token & 0x80), bool(token & 0x40)

    def read_attributes(allowed: set[str]) -> tuple[SIAttribute, ...]:
        nonlocal offset
        attributes, offset = parse_si_attribute_list(data, offset, table)

        for attribute in attributes:
            if attribute.name not in allowed:
                raise SIParseError(
                    f"Attribute {attribute.name} is not valid on this SI element."
                )

        return attributes

    def read_indication() -> tuple[tuple[SIAttribute, ...], bytes]:
        has_attributes, has_content = read_element(0x06, 2)

        attributes = (
            read_attributes({"href", "si-id", "created", "si-expires", "action"})
            if has_attributes
            else ()
        )
        text = read_text_content() if has_content else b""
        return attributes, text

    def read_item() -> ParsedSIItem:
        has_attributes, has_content = read_element(0x08, 3)

        if not has_attributes:
            raise SIParseError("SI item requires a class attribute.")

        attributes = read_attributes({"class"})
        if not any(attribute.name == "class" for attribute in attributes):
            raise SIParseError("SI item requires a class attribute.")

        text = read_text_content() if has_content else b""
        return ParsedSIItem(attributes=attributes, text=text)

    def read_info() -> tuple[ParsedSIItem, ...]:
        nonlocal offset
        has_attributes, has_content = read_element(0x07, 2)

        if has_attributes:
            raise SIParseError("SI info element cannot have attributes.")
        if not has_content:
            raise SIParseError("SI info element must contain at least one item.")

        items = []

        while offset < len(data):
            token = data[offset]

            if token == 0x01:
                offset += 1
                count_token()
                break

            if token == 0x00:
                offset += 1
                count_token()
                if offset >= len(data):
                    raise SIParseError("Truncated SI code-page switch.")
                page = data[offset]
                offset += 1
                if page != 0:
                    raise SIParseError("Uninspected SI tag code page.")
                continue

            if token & 0x3F != 0x08:
                raise SIParseError("SI info may contain only item elements.")

            items.append(read_item())

        else:
            raise SIParseError("Unterminated SI info element.")

        if not items:
            raise SIParseError("SI info must contain one or more items.")

        return tuple(items)

    has_attributes, has_content = read_element(0x05, 1)

    if has_attributes:
        raise SIParseError("SI root element cannot have attributes.")
    if not has_content:
        raise SIParseError("SI root element must contain an indication.")

    indication_attributes = None
    indication_text = b""
    items = ()

    while offset < len(data):
        token = data[offset]

        if token == 0x01:
            offset += 1
            count_token()
            break

        if token == 0x00:
            offset += 1
            count_token()
            if offset >= len(data):
                raise SIParseError("Truncated SI code-page switch.")
            page = data[offset]
            offset += 1
            if page != 0:
                raise SIParseError("Uninspected SI tag code page.")
            continue

        tag = token & 0x3F

        if tag == 0x06:
            if indication_attributes is not None:
                raise SIParseError("SI document contains multiple indications.")
            indication_attributes, indication_text = read_indication()

        elif tag == 0x07:
            if indication_attributes is None:
                raise SIParseError("SI info must follow the indication.")
            if items:
                raise SIParseError("SI document contains multiple info elements.")
            items = read_info()

        else:
            raise SIParseError("Unexpected element inside SI root.")

    else:
        raise SIParseError("Unterminated SI root element.")

    if indication_attributes is None:
        raise SIParseError("SI document must contain one indication.")

    if offset != len(data):
        raise SIParseError("Trailing data after SI root element.")

    return ParsedSI(
        indication_attributes=indication_attributes,
        indication_text=indication_text,
        items=items,
    )
