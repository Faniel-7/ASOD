"""Semantic validation for registered WSP header fields."""

from security.parsers.wsp import WSPParseError, decode_uintvar
from security.parsers.wsp_header_fields import ParsedWSPHeaderField
from security.parsers.wsp_integer import (
    WSPIntegerParseError,
    read_wsp_integer,
)
from security.parsers.wsp_text import (
    WSPTextParseError,
    read_wsp_text_string,
)


class WSPHeaderSemanticParseError(ValueError):
    """Raised when a known WSP header value is semantically invalid."""


CONTENT_LENGTH_HEADER_CODE = 0x0D
CONTENT_LOCATION_HEADER_CODE = 0x0E
CONTENT_RANGE_HEADER_CODE = 0x3E
CONTENT_MD5_HEADER_CODE = 0x0F
ETAG_HEADER_CODE = 0x13
FROM_HEADER_CODE = 0x15
HOST_HEADER_CODE = 0x16
LOCATION_HEADER_CODE = 0x1C
DATE_HEADER_CODE = 0x12
EXPIRES_HEADER_CODE = 0x14
LAST_MODIFIED_HEADER_CODE = 0x1D
IF_MODIFIED_SINCE_HEADER_CODE = 0x17
IF_UNMODIFIED_SINCE_HEADER_CODE = 0x1B
X_WAP_APPLICATION_ID_HEADER_CODE = 0x2F
X_WAP_CONTENT_URI_HEADER_CODE = 0x30
X_WAP_INITIATOR_URI_HEADER_CODE = 0x31
X_WAP_TOD_HEADER_CODE = 0x3F
CONTENT_ID_HEADER_CODE = 0x40
DEFAULT_HEADER_CODE_PAGE = 1


def _validate_date_value(raw_value: bytes) -> None:
    """Validate a WSP Date-value encoded as a Long-integer."""

    if not raw_value:
        raise WSPHeaderSemanticParseError("Date-value is missing.")

    value_length = raw_value[0]

    if not 1 <= value_length <= 30:
        raise WSPHeaderSemanticParseError(
            "Date-value must contain between 1 and 30 integer octets."
        )

    if len(raw_value) != value_length + 1:
        raise WSPHeaderSemanticParseError(
            "Date-value length does not match its encoded data."
        )

    encoded_value = raw_value[1:]

    if value_length > 1 and encoded_value[0] == 0:
        raise WSPHeaderSemanticParseError(
            "Date-value uses unnecessary leading zero octets."
        )


def _validate_text_string_header(
    raw_value: bytes,
    header_name: str,
) -> None:
    """Validate a header value encoded as one WSP Text-string."""

    try:
        _, value_end = read_wsp_text_string(raw_value, 0)
    except WSPTextParseError as error:
        raise WSPHeaderSemanticParseError(
            f"{header_name} must contain a valid WSP Text-string."
        ) from error

    if value_end != len(raw_value):
        raise WSPHeaderSemanticParseError(
            f"{header_name} contains unexpected trailing bytes."
        )


def _validate_from_value(raw_value: bytes) -> None:
    """Validate a conservative RFC 822 mailbox in a WSP Text-string."""

    try:
        value, value_end = read_wsp_text_string(raw_value, 0)
    except WSPTextParseError as error:
        raise WSPHeaderSemanticParseError(
            "From must contain a valid WSP Text-string."
        ) from error

    if value_end != len(raw_value):
        raise WSPHeaderSemanticParseError("From contains unexpected trailing bytes.")

    try:
        address = value.decode("ascii")
    except UnicodeDecodeError as error:
        raise WSPHeaderSemanticParseError(
            "From address must use ASCII characters."
        ) from error

    if address.count("@") != 1:
        raise WSPHeaderSemanticParseError("From must contain one mailbox address.")

    local, domain = address.split("@")

    if not local or not domain or len(address) > 254:
        raise WSPHeaderSemanticParseError("From contains an invalid mailbox address.")

    atom_chars = set(
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789"
        "!#$%&'*+-/=?^_`{|}~."
    )

    if (
        local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or any(char not in atom_chars for char in local)
    ):
        raise WSPHeaderSemanticParseError(
            "From contains an invalid mailbox local part."
        )

    labels = domain.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or any(
            not (char.isascii() and (char.isalnum() or char == "-")) for char in label
        )
        for label in labels
    ):
        raise WSPHeaderSemanticParseError("From contains an invalid mailbox domain.")


def _validate_content_location(raw_value: bytes) -> None:
    """Validate Content-Location as a WSP Text-string."""

    _validate_text_string_header(raw_value, "Content-Location")


def _validate_content_range(raw_value: bytes) -> None:
    """Validate the Value-length and encoded Content-Range value."""

    if not raw_value:
        raise WSPHeaderSemanticParseError("Content-Range value is missing.")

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
            raise WSPHeaderSemanticParseError("Content-Range entity length is missing.")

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
        raise WSPHeaderSemanticParseError("Content-MD5 value is missing.")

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


def _validate_uri_value(raw_value: bytes, header_name: str) -> None:
    """Validate a URI-value's WSP Text-string encoding."""

    try:
        value, value_end = read_wsp_text_string(raw_value, 0)
    except WSPTextParseError as error:
        raise WSPHeaderSemanticParseError(
            f"{header_name} must contain a valid WSP URI-value."
        ) from error

    if value_end != len(raw_value) or not value:
        raise WSPHeaderSemanticParseError(
            f"{header_name} contains an invalid or empty URI-value."
        )


def _validate_x_wap_application_id(raw_value: bytes) -> None:
    """Validate X-Wap-Application-Id as Integer-value or URI-value."""

    try:
        _, value_end = read_wsp_integer(raw_value)
    except WSPIntegerParseError:
        _validate_uri_value(raw_value, "X-Wap-Application-Id")
        return

    if value_end != len(raw_value):
        raise WSPHeaderSemanticParseError(
            "X-Wap-Application-Id contains unexpected trailing bytes."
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

    if field.field_code in (
        DATE_HEADER_CODE,
        EXPIRES_HEADER_CODE,
        LAST_MODIFIED_HEADER_CODE,
        IF_MODIFIED_SINCE_HEADER_CODE,
        IF_UNMODIFIED_SINCE_HEADER_CODE,
        X_WAP_TOD_HEADER_CODE,
    ):
        _validate_date_value(field.raw_value)
        return

    if field.field_code == ETAG_HEADER_CODE:
        _validate_text_string_header(field.raw_value, "ETag")
        return

    if field.field_code == FROM_HEADER_CODE:
        _validate_from_value(field.raw_value)
        return

    if field.field_code == X_WAP_APPLICATION_ID_HEADER_CODE:
        _validate_x_wap_application_id(field.raw_value)
        return

    if field.field_code in (
        X_WAP_CONTENT_URI_HEADER_CODE,
        X_WAP_INITIATOR_URI_HEADER_CODE,
    ):
        header_name = (
            "X-Wap-Content-URI"
            if field.field_code == X_WAP_CONTENT_URI_HEADER_CODE
            else "X-Wap-Initiator-URI"
        )
        _validate_uri_value(field.raw_value, header_name)
        return

    if field.field_code == CONTENT_ID_HEADER_CODE:
        _validate_text_string_header(field.raw_value, "Content-ID")
        return

    if field.field_code == HOST_HEADER_CODE:
        _validate_text_string_header(field.raw_value, "Host")
        return

    if field.field_code == LOCATION_HEADER_CODE:
        _validate_text_string_header(field.raw_value, "Location")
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
