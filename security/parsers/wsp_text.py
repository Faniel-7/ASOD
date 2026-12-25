"""Shared utilities for validating WSP text encodings."""


class WSPTextParseError(ValueError):
    """Raised when WSP text is malformed."""


def validate_wsp_text(data: bytes) -> None:
    """Reject invalid control characters in WSP TEXT octets."""

    if not isinstance(data, bytes):
        raise WSPTextParseError("Text input must be bytes.")

    if any(octet < 0x20 or octet == 0x7F for octet in data):
        raise WSPTextParseError(
            "Text contains invalid control characters."
        )


def read_wsp_text_string(
    data: bytes,
    offset: int,
) -> tuple[bytes, int]:
    """Read and validate a WSP Text-string."""

    if not isinstance(data, bytes):
        raise WSPTextParseError("Text input must be bytes.")

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise WSPTextParseError("Text offset must be an integer.")

    if offset < 0 or offset >= len(data):
        raise WSPTextParseError("Text-string is missing.")

    quoted = data[offset] == 0x7F

    if quoted:
        offset += 1

    end = data.find(b"\x00", offset)

    if end < 0:
        raise WSPTextParseError(
            "Text-string is not null-terminated."
        )

    value = data[offset:end]
    validate_wsp_text(value)

    if quoted:
        if not value or value[0] < 0x80:
            raise WSPTextParseError(
                "Unnecessary or invalid Text-string quote marker."
            )
    elif value and value[0] >= 0x80:
        raise WSPTextParseError(
            "Text-string requires a quote marker."
        )

    return value, end + 1
