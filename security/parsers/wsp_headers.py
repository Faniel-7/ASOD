from dataclasses import dataclass

from security.parsers.message import MAX_MESSAGE_SIZE
from security.parsers.wsp import WSPParseError, decode_uintvar


class WSPHeaderParseError(ValueError):
    """Raised when a WSP Content-Type value is invalid."""


@dataclass(frozen=True)
class ParsedContentType:
    media_type_code: int | None
    media_type_text: str | None
    parameters: bytes
    is_general_form: bool
    consumed: int


def _parse_media_type(
    value: bytes,
) -> tuple[int | None, str | None, bytes]:
    """Parse a media type inside a bounded Content-Type value."""

    if not value:
        raise WSPHeaderParseError("Content-Type media type is missing.")

    first_octet = value[0]

    # Short-integer: one octet with the high bit set.
    if first_octet & 0x80:
        return first_octet & 0x7F, None, value[1:]

    # Long-integer: length followed by an unsigned big-endian integer.
    if first_octet <= 0x1E:
        integer_length = first_octet

        if integer_length == 0:
            raise WSPHeaderParseError(
                "Long-integer length cannot be zero."
            )

        if integer_length > len(value) - 1:
            raise WSPHeaderParseError(
                "Long-integer exceeds available Content-Type data."
            )

        integer_bytes = value[1:1 + integer_length]

        if integer_length > 1 and integer_bytes[0] == 0:
            raise WSPHeaderParseError(
                "Long-integer is not minimally encoded."
            )

        media_type_code = int.from_bytes(integer_bytes, "big")

        if media_type_code <= 0x7F:
            raise WSPHeaderParseError(
                "Long-integer used for a value that fits a short-integer."
            )

        return (
            media_type_code,
            None,
            value[1 + integer_length:],
        )

    # Extension-media: null-terminated text.
    terminator = value.find(b"\x00")

    if terminator < 0:
        raise WSPHeaderParseError(
            "Text media type is not terminated."
        )

    media_type_bytes = value[:terminator]

    if not media_type_bytes:
        raise WSPHeaderParseError("Text media type is empty.")

    try:
        media_type = media_type_bytes.decode("ascii")
    except UnicodeDecodeError as error:
        raise WSPHeaderParseError(
            "Text media type must contain ASCII characters."
        ) from error

    if "/" not in media_type:
        raise WSPHeaderParseError(
            "Text media type has an invalid format."
        )

    return None, media_type, value[terminator + 1:]


def parse_content_type(
    data: bytes,
    offset: int = 0,
) -> ParsedContentType:
    """Parse one WSP Content-Type value without reading beyond its bounds."""

    if not isinstance(data, bytes):
        raise WSPHeaderParseError("Content-Type input must be bytes.")

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise WSPHeaderParseError("Offset must be an integer.")

    if offset < 0 or offset >= len(data):
        raise WSPHeaderParseError("Content-Type value is missing.")

    first_octet = data[offset]

    # General form: Value-length followed by Media-type and parameters.
    if first_octet <= 0x1F:
        if first_octet <= 0x1E:
            value_length = first_octet
            value_start = offset + 1
        else:
            try:
                value_length, value_start = decode_uintvar(
                    data,
                    offset + 1,
                )
            except WSPParseError as error:
                raise WSPHeaderParseError(
                    "Invalid Content-Type value length."
                ) from error

        if value_length == 0:
            raise WSPHeaderParseError(
                "Content-Type value cannot be empty."
            )

        if value_length > MAX_MESSAGE_SIZE:
            raise WSPHeaderParseError(
                "Content-Type value is too large."
            )

        available_length = len(data) - value_start

        if value_length > available_length:
            raise WSPHeaderParseError(
                "Content-Type length exceeds available header data."
            )

        value_end = value_start + value_length
        bounded_value = data[value_start:value_end]

        code, media_text, parameters = _parse_media_type(
            bounded_value
        )

        return ParsedContentType(
            media_type_code=code,
            media_type_text=media_text,
            parameters=parameters,
            is_general_form=True,
            consumed=value_end - offset,
        )

    # Constrained form: short-integer or text media type.
    if first_octet & 0x80:
        return ParsedContentType(
            media_type_code=first_octet & 0x7F,
            media_type_text=None,
            parameters=b"",
            is_general_form=False,
            consumed=1,
        )

    terminator = data.find(b"\x00", offset)

    if terminator < 0:
        raise WSPHeaderParseError(
            "Constrained text media type is not terminated."
        )

    media_type_bytes = data[offset:terminator]

    try:
        media_type = media_type_bytes.decode("ascii")
    except UnicodeDecodeError as error:
        raise WSPHeaderParseError(
            "Text media type must contain ASCII characters."
        ) from error

    if not media_type or "/" not in media_type:
        raise WSPHeaderParseError(
            "Text media type has an invalid format."
        )

    return ParsedContentType(
        media_type_code=None,
        media_type_text=media_type,
        parameters=b"",
        is_general_form=False,
        consumed=terminator + 1 - offset,
    )
