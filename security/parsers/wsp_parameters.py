from dataclasses import dataclass

from security.parsers.wsp import WSPParseError, decode_uintvar
from security.parsers.wsp_integer import (
    WSPIntegerParseError,
    read_wsp_integer,
)
from security.parsers.wsp_text import (
    WSPTextParseError,
    read_wsp_text_string,
    validate_wsp_text,
)


class WSPParameterParseError(ValueError):
    """Raised when a WSP parameter is malformed or unsupported."""


@dataclass(frozen=True)
class ParsedWSPParameter:
    token: int | None
    name: str | None
    value: int | bytes | None
    value_kind: str
    raw_value: bytes
    is_typed: bool
    consumed: int


# Well-known parameter token -> expected value encoding.
_PARAMETER_TYPES = {
    0x00: "q",
    0x01: "integer",
    0x02: "version",
    0x03: "integer",
    0x04: "untyped",
    0x05: "text_string",
    0x06: "text_string",
    0x07: "field_name",
    0x08: "short_integer",
    0x09: "constrained",
    # Deprecated WSP 1.2/1.3 assignments retained for compatibility.
    0x0A: "text_string",
    0x0B: "text_string",
    0x0C: "text_string",
    0x0D: "text_string",
    0x0E: "integer",
    0x0F: "text_string",
    0x10: "no_value",
    0x11: "short_integer",
    0x12: "text",
    0x13: "date",
    0x14: "date",
    0x15: "date",
    0x16: "integer",
    0x17: "text",
    0x18: "text",
    0x19: "text",
    0x1A: "text",
    0x1B: "text",
    0x1C: "text",
    0x1D: "text",
}


_TOKEN_CHARACTERS = frozenset(
    b"abcdefghijklmnopqrstuvwxyz"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    b"0123456789"
    b"!#$%&'*+-.^_`|~"
)


def _validate_text(data: bytes) -> None:
    """Validate WSP TEXT octets using the shared utility."""

    try:
        validate_wsp_text(data)
    except WSPTextParseError as error:
        raise WSPParameterParseError(str(error)) from error


def _read_integer(data: bytes, offset: int) -> tuple[int, int]:
    """Read a WSP Integer-value using the shared decoder."""

    try:
        return read_wsp_integer(data, offset)
    except WSPIntegerParseError as error:
        raise WSPParameterParseError(str(error)) from error


def _read_short_integer(
    data: bytes,
    offset: int,
) -> tuple[int, int]:
    """Read a WSP Short-integer."""

    if offset >= len(data):
        raise WSPParameterParseError("Short-integer is missing.")

    octet = data[offset]

    if not octet & 0x80:
        raise WSPParameterParseError("Invalid short-integer encoding.")

    return octet & 0x7F, offset + 1


def _read_text_value(
    data: bytes,
    offset: int,
) -> tuple[bytes | None, int, str]:
    """Read a WSP Text-value: No-value, Token-text, or Quoted-string."""

    if offset >= len(data):
        raise WSPParameterParseError("Text value is missing.")

    if data[offset] == 0:
        return None, offset + 1, "no_value"

    quoted = data[offset] == 0x22
    start = offset + 1 if quoted else offset

    end = data.find(b"\x00", start)

    if end < 0:
        raise WSPParameterParseError(
            "Text value is not null-terminated."
        )

    value = data[start:end]
    _validate_text(value)

    if quoted:
        return value, end + 1, "quoted_text"

    if not value:
        raise WSPParameterParseError("Token-text is empty.")

    if any(octet not in _TOKEN_CHARACTERS for octet in value):
        raise WSPParameterParseError(
            "Unquoted text value contains invalid token characters."
        )

    return value, end + 1, "token_text"

def _read_extension_media(
    data: bytes,
    offset: int,
) -> tuple[bytes, int]:
    """Read a WSP Extension-media value."""

    if offset >= len(data):
        raise WSPParameterParseError("Extension-media is missing.")

    end = data.find(b"\x00", offset)

    if end < 0:
        raise WSPParameterParseError(
            "Extension-media is not null-terminated."
        )

    value = data[offset:end]
    _validate_text(value)

    return value, end + 1   

def _read_text_string(
    data: bytes,
    offset: int,
) -> tuple[bytes, int]:
    """Read a WSP Text-string using the shared utility."""

    try:
        return read_wsp_text_string(data, offset)
    except WSPTextParseError as error:
        raise WSPParameterParseError(str(error)) from error


def _read_q_value(
    data: bytes,
    offset: int,
) -> tuple[int, int]:
    """Read a one- or two-octet WSP Q-value."""

    if offset >= len(data):
        raise WSPParameterParseError("Q-value is missing.")

    try:
        value, next_offset = decode_uintvar(data, offset)
    except WSPParseError as error:
        raise WSPParameterParseError("Invalid Q-value.") from error

    if next_offset - offset > 2 or not 1 <= value <= 1099:
        raise WSPParameterParseError("Invalid Q-value encoding.")

    return value, next_offset


def _read_compact_value(
    data: bytes,
    offset: int,
    value_type: str,
) -> tuple[int | bytes | None, str, int]:
    """Read the expected compact representation of a typed parameter."""

    if value_type == "integer":
        value, end = _read_integer(data, offset)
        return value, "integer", end

    if value_type == "date":
        if offset >= len(data) or not 1 <= data[offset] <= 30:
            raise WSPParameterParseError(
                "Date value must use long-integer encoding."
            )

        value, end = _read_integer(data, offset)
        return value, "date", end

    if value_type == "short_integer":
        value, end = _read_short_integer(data, offset)
        return value, "short_integer", end

    if value_type == "text_string":
        value, end = _read_text_string(data, offset)
        return value, "text_string", end

    if value_type == "version":
        if offset < len(data) and data[offset] & 0x80:
            value, end = _read_short_integer(data, offset)
            return value, "short_integer", end

        value, end = _read_text_string(data, offset)
        return value, "text_string", end

    if value_type == "constrained":
        if offset < len(data) and data[offset] & 0x80:
            value, end = _read_short_integer(data, offset)
            return value, "short_integer", end

        value, end = _read_extension_media(data, offset)
        return value, "extension_media", end

    if value_type == "field_name":
        if offset < len(data) and data[offset] & 0x80:
            value, end = _read_short_integer(data, offset)
            return value, "short_integer", end

        value, end, kind = _read_text_value(data, offset)

        if kind != "token_text" or value is None:
            raise WSPParameterParseError(
                "Field-name must be a token or short-integer."
            )

        return value, "token_text", end

    if value_type == "q":
        value, end = _read_q_value(data, offset)
        return value, "q_value", end

    if value_type == "untyped":
        if offset >= len(data):
            raise WSPParameterParseError("Parameter value is missing.")

        first = data[offset]

        if first & 0x80 or 1 <= first <= 30:
            value, end = _read_integer(data, offset)
            return value, "integer", end

        value, end, kind = _read_text_value(data, offset)
        return value, kind, end

    if value_type == "text":
        value, end, kind = _read_text_value(data, offset)
        return value, kind, end

    if value_type == "no_value":
        raise WSPParameterParseError(
            "Expected the no-value marker."
        )

    raise WSPParameterParseError("Unsupported parameter value type.")


def _read_parameter_value(
    data: bytes,
    offset: int,
    value_type: str,
) -> tuple[int | bytes | None, str, int]:
    """Read a typed value, including its permitted Text-value fallback."""

    if offset >= len(data):
        raise WSPParameterParseError("Parameter value is missing.")

    # WSP permits a parameter to have no value, regardless of its
    # expected compact representation.
    if data[offset] == 0:
        return None, "no_value", offset + 1

    if value_type == "text":
        value, end, kind = _read_text_value(data, offset)
        return value, kind, end

    if value_type == "untyped":
        return _read_compact_value(data, offset, value_type)

    try:
        return _read_compact_value(data, offset, value_type)
    except WSPParameterParseError as compact_error:
        try:
            value, end, kind = _read_text_value(data, offset)
            return value, kind, end
        except WSPParameterParseError:
            raise compact_error


def _read_parameter_token(
    data: bytes,
    offset: int,
) -> tuple[int, int]:
    return _read_integer(data, offset)


def _read_parameter_name(
    data: bytes,
    offset: int,
) -> tuple[str, int]:
    end = data.find(b"\x00", offset)

    if end < 0:
        raise WSPParameterParseError(
            "Untyped parameter name is not null-terminated."
        )

    encoded_name = data[offset:end]

    if not encoded_name:
        raise WSPParameterParseError("Untyped parameter name is empty.")

    if any(octet not in _TOKEN_CHARACTERS for octet in encoded_name):
        raise WSPParameterParseError(
            "Untyped parameter name contains invalid token characters."
        )

    return encoded_name.decode("ascii"), end + 1


def parse_wsp_parameters(
    data: bytes,
) -> tuple[ParsedWSPParameter, ...]:
    """Parse parameters within an already-bounded Content-Type value."""

    if not isinstance(data, bytes):
        raise WSPParameterParseError("Parameter data must be bytes.")

    parameters = []
    offset = 0

    while offset < len(data):
        parameter_start = offset
        first = data[offset]

        if first & 0x80 or 1 <= first <= 30:
            token, value_offset = _read_parameter_token(data, offset)

            value_type = _PARAMETER_TYPES.get(token)

            if value_type is None:
                raise WSPParameterParseError(
                    f"Unsupported typed parameter token: {token}."
                )

            value, kind, end = _read_parameter_value(
                data,
                value_offset,
                value_type,
            )

            if end <= parameter_start:
                raise WSPParameterParseError(
                    "Parameter parser made no progress."
                )

            parameters.append(
                ParsedWSPParameter(
                    token=token,
                    name=None,
                    value=value,
                    value_kind=kind,
                    raw_value=data[value_offset:end],
                    is_typed=True,
                    consumed=end - parameter_start,
                )
            )

            offset = end
            continue

        name, value_offset = _read_parameter_name(data, offset)

        value, kind, end = _read_parameter_value(
            data,
            value_offset,
            "untyped",
        )

        if end <= parameter_start:
            raise WSPParameterParseError(
                "Parameter parser made no progress."
            )

        parameters.append(
            ParsedWSPParameter(
                token=None,
                name=name,
                value=value,
                value_kind=kind,
                raw_value=data[value_offset:end],
                is_typed=False,
                consumed=end - parameter_start,
            )
        )

        offset = end

    return tuple(parameters)
