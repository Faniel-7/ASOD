"""Shared utilities for safely decoding WSP integer values."""


class WSPIntegerParseError(ValueError):
    """Raised when a WSP integer is malformed."""


def read_wsp_integer(
    data: bytes,
    offset: int = 0,
) -> tuple[int, int]:
    """Read a WSP Integer-value and return its value and next offset."""

    if not isinstance(data, bytes):
        raise WSPIntegerParseError("Integer input must be bytes.")

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise WSPIntegerParseError("Integer offset must be an integer.")

    if offset < 0 or offset >= len(data):
        raise WSPIntegerParseError("Integer value is missing.")

    first = data[offset]

    if first & 0x80:
        return first & 0x7F, offset + 1

    if not 1 <= first <= 30:
        raise WSPIntegerParseError("Invalid long-integer length.")

    end = offset + 1 + first

    if end > len(data):
        raise WSPIntegerParseError("Long-integer is truncated.")

    encoded = data[offset + 1:end]

    if len(encoded) > 1 and encoded[0] == 0:
        raise WSPIntegerParseError(
            "Long-integer uses unnecessary leading zero octets."
        )

    value = int.from_bytes(encoded, "big")

    if value <= 0x7F:
        raise WSPIntegerParseError(
            "Long-integer should use short-integer encoding."
        )

    return value, end
