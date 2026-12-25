from dataclasses import dataclass

from security.parsers.message import MAX_MESSAGE_SIZE
from security.parsers.wsp import WSPParseError, decode_uintvar
from security.parsers.wsp_registry import lookup_wsp_header_name
from security.parsers.wsp_text import (
    WSPTextParseError,
    read_wsp_text_string,
)

DEFAULT_HEADER_CODE_PAGE = 1


class WSPHeaderFieldsParseError(ValueError):
    """Raised when WSP header fields are structurally invalid."""


@dataclass(frozen=True)
class ParsedWSPHeaderField:
    field_code: int | None
    code_page: int | None
    name: str | None
    raw_value: bytes
    registered_name: str | None = None


def _read_text(
    data: bytes,
    offset: int,
    label: str,
) -> tuple[bytes, int]:
    """Read a null-terminated text field."""

    terminator = data.find(b"\x00", offset)

    if terminator < 0:
        raise WSPHeaderFieldsParseError(
            f"{label} is not null-terminated."
        )

    return data[offset:terminator], terminator + 1


def _validate_token(data: bytes) -> None:
    """Validate an ASCII token used as an application header name."""

    separators = b'()<>@,;:\\"/[]?={} \t'

    if not data:
        raise WSPHeaderFieldsParseError(
            "Application header name cannot be empty."
        )

    for octet in data:
        if not 0x21 <= octet <= 0x7E or octet in separators:
            raise WSPHeaderFieldsParseError(
                "Application header name contains invalid characters."
            )


def _skip_well_known_value(
    data: bytes,
    offset: int,
) -> int:
    """Find the end of a well-known header value safely."""

    if offset >= len(data):
        raise WSPHeaderFieldsParseError(
            "Well-known header value is missing."
        )

    first_octet = data[offset]

    if first_octet <= 0x1E:
        value_length = first_octet
        value_start = offset + 1

    elif first_octet == 0x1F:
        try:
            value_length, value_start = decode_uintvar(
                data,
                offset + 1,
            )
        except WSPParseError as error:
            raise WSPHeaderFieldsParseError(
                "Invalid header value length."
            ) from error

    elif first_octet <= 0x7F:
        try:
            _, value_end = read_wsp_text_string(data, offset)
        except WSPTextParseError as error:
            raise WSPHeaderFieldsParseError(
                str(error)
            ) from error
        return value_end

    else:
        return offset + 1

    available_length = len(data) - value_start

    if value_length > available_length:
        raise WSPHeaderFieldsParseError(
            "Header value exceeds available data."
        )

    return value_start + value_length


def parse_wsp_header_fields(
    data: bytes,
) -> tuple[ParsedWSPHeaderField, ...]:
    """Parse additional WSP header fields without decoding their meaning."""

    if not isinstance(data, bytes):
        raise WSPHeaderFieldsParseError(
            "Header fields input must be bytes."
        )

    if len(data) > MAX_MESSAGE_SIZE:
        raise WSPHeaderFieldsParseError(
            "Header fields exceed the maximum size."
        )

    fields = []
    offset = 0
    code_page = DEFAULT_HEADER_CODE_PAGE

    while offset < len(data):
        first_octet = data[offset]

        # Short-cut header code-page shift.
        if 0x01 <= first_octet <= 0x1F:
            code_page = first_octet
            offset += 1
            continue

        # Explicit header code-page shift.
        if first_octet == 0x7F:
            if offset + 1 >= len(data):
                raise WSPHeaderFieldsParseError(
                    "Header code-page shift is truncated."
                )

            new_code_page = data[offset + 1]

            if new_code_page == 0:
                raise WSPHeaderFieldsParseError(
                    "Header code page cannot be zero."
                )

            code_page = new_code_page
            offset += 2
            continue

        # Well-known numeric header name.
        if first_octet >= 0x80:
            field_code = first_octet & 0x7F
            value_start = offset + 1

            value_end = _skip_well_known_value(
                data,
                value_start,
            )

            fields.append(
                ParsedWSPHeaderField(
                    field_code=field_code,
                    code_page=code_page,
                    name=None,
                    registered_name=lookup_wsp_header_name(
                        field_code, code_page
                    ),
                    raw_value=data[value_start:value_end],
                )
            )

            offset = value_end
            continue

        # Application-defined textual header name.
        if 0x20 <= first_octet <= 0x7E:
            name_bytes, value_start = _read_text(
                data,
                offset,
                "Application header name",
            )

            _validate_token(name_bytes)

            try:
                name = name_bytes.decode("ascii")
            except UnicodeDecodeError as error:
                raise WSPHeaderFieldsParseError(
                    "Application header name must be ASCII."
                ) from error

            try:
                _, value_end = read_wsp_text_string(
                    data,
                    value_start,
                )
            except WSPTextParseError as error:
                raise WSPHeaderFieldsParseError(
                    str(error)
                ) from error

            fields.append(
                ParsedWSPHeaderField(
                    field_code=None,
                    code_page=None,
                    name=name,
                    registered_name=None,
                    raw_value=data[value_start:value_end],
                )
            )

            offset = value_end
            continue

        raise WSPHeaderFieldsParseError(
            "Invalid WSP header field identifier."
        )

    return tuple(fields)
