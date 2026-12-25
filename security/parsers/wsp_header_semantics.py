"""Semantic validation for registered WSP header fields."""

from security.parsers.wsp import WSPParseError, decode_uintvar
from security.parsers.wsp_header_fields import ParsedWSPHeaderField
from security.parsers.wsp_text import (
    WSPTextParseError,
    read_wsp_text_string,
)
from security.parsers.wsp_text import (
    WSPTextParseError,
    read_wsp_text_string,
)
from security.parsers.wsp_integer import (
    WSPIntegerParseError,
    read_wsp_integer,
)


class WSPHeaderSemanticParseError(ValueError):
    """Raised when a known WSP header value is semantically invalid."""


CONTENT_LENGTH_HEADER_CODE = 0x0D
CONTENT_LOCATION_HEADER_CODE = 0x0E
CONTENT_LOCATION_HEADER_CODE = 0x0E
CONTENT_RANGE_HEADER_CODE = 0x3E
CONTENT_MD5_HEADER_CODE = 0x0F
DEFAULT_HEADER_CODE_PAGE = 1




def _validate_content_location(raw_value: bytes) -> None:
    """Validate Content-Location as a WSP Text-string."""

    try:
        _, value_end = read_wsp_text_string(raw_value, 0)
    except WSPTextParseError as error:
        raise WSPHeaderSemanticParseError(
            "Content-Location must contain a valid WSP Text-string."
        ) from error

    if value_end != len(raw_value):
        raise WSPHeaderSemanticParseError(
            "Content-Location contains unexpected trailing bytes."
        )



def _validate_content_location(raw_value: bytes) -> None:
    """Validate Content-Location as a WSP Text-string."""

    try:
        _, value_end = read_wsp_text_string(raw_value, 0)
    except WSPTextParseError as error:
        raise WSPHeaderSemanticParseError(
            "Content-Location must contain a valid WSP Text-string."
        ) from error

    if value_end != len(raw_value):
        raise WSPHeaderSemanticParseError(
            "Content-Location contains unexpected trailing bytes."
        )


def _validate_content_range(raw_value: bytes) -> None:
    """Validate the Value-length and encoded Content-Range value."""

    if not raw_value:
        raise WSPHeaderSemanticParseError(
            "Content-Range value is missing."
        )

    first_octet = raw_value[0]

    try:
        if first_octet <= 0x1E:
            value_length = first_octet
            value_start = 1
        elif first_octet == 0x1F:
            value_length, value_start = decode_uintvar(raw_value, 1)
        else:
            raise WSPHeaderSemanticParseError(
                "Content-Range has an invalid Value-length."
            )

        if value_length != len(raw_value) - value_start:
            raise WSPHeaderSemanticParseError(
                "Content-Range Value-length does not match its data."
            )

        value = raw_value[value_start:]

        _, offset = decode_uintvar(value, 0)

        if offset >= len(value):
            raise WSPHeaderSemanticParseError(
                "Content-Range entity length is missing."
            )

        if value[offset] == 0x80:
            offset += 1
        else:
            _, offset = decode_uintvar(value, offset)

    except WSPParseError as error:
        raise WSPHeaderSemanticParseError(
            "Content-Range contains an invalid uintvar or length."
        ) from error

    if offset != len(value):
        raise WSPHeaderSemanticParseError(
            "Content-Range contains unexpected trailing bytes."
        )



def _validate_content_md5(raw_value: bytes) -> None:
    """Validate the Value-length and 16-byte Content-MD5 digest."""

    if not raw_value:
        raise WSPHeaderSemanticParseError(
            "Content-MD5 value is missing."
        )

    first_octet = raw_value[0]

    try:
        if first_octet <= 0x1E:
            value_length = first_octet
            value_start = 1
        elif first_octet == 0x1F:
            value_length, value_start = decode_uintvar(raw_value, 1)
        else:
            raise WSPHeaderSemanticParseError(
                "Content-MD5 has an invalid Value-length."
            )

    except WSPParseError as error:
        raise WSPHeaderSemanticParseError(
            "Content-MD5 Value-length is invalid."
        ) from error

    if value_length != 16:
        raise WSPHeaderSemanticParseError(
            "Content-MD5 digest must be exactly 16 bytes."
        )

    if len(raw_value) - value_start != value_length:
        raise WSPHeaderSemanticParseError(
            "Content-MD5 Value-length does not match its data."
        )

def validate_wsp_header_semantics(
    field: ParsedWSPHeaderField,
    body_length: int | None = None,
) -> None:
    """Validate the value format of supported WSP header fields."""

    if not isinstance(field, ParsedWSPHeaderField):
        raise WSPHeaderSemanticParseError(
            "Header field must be a ParsedWSPHeaderField."
        )

    # Other code pages remain uninterpreted.
    if field.code_page != DEFAULT_HEADER_CODE_PAGE:
        return

    if field.field_code == CONTENT_LOCATION_HEADER_CODE:
        _validate_content_location(field.raw_value)
        return

    if field.field_code == CONTENT_LOCATION_HEADER_CODE:
        _validate_content_location(field.raw_value)
        return

    if field.field_code == CONTENT_RANGE_HEADER_CODE:
        _validate_content_range(field.raw_value)
        return

    if field.field_code == CONTENT_MD5_HEADER_CODE:
        _validate_content_md5(field.raw_value)
        return

    if field.field_code != CONTENT_LENGTH_HEADER_CODE:
        return

    try:
        content_length, value_end = read_wsp_integer(field.raw_value)
    except WSPIntegerParseError as error:
        raise WSPHeaderSemanticParseError(
            "Content-Length must contain a valid WSP Integer-value."
        ) from error

    if value_end != len(field.raw_value):
        raise WSPHeaderSemanticParseError(
            "Content-Length contains unexpected trailing bytes."
        )

    if body_length is not None:
        if (
            isinstance(body_length, bool)
            or not isinstance(body_length, int)
            or body_length < 0
        ):
            raise WSPHeaderSemanticParseError(
                "Body length must be a non-negative integer."
            )

        if content_length != body_length:
            raise WSPHeaderSemanticParseError(
                "Content-Length does not match the actual body length."
            )
