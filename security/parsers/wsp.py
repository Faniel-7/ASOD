from dataclasses import dataclass

from security.parsers.message import MAX_MESSAGE_SIZE

WSP_PDU_TYPE_PUSH = 0x06
WSP_PDU_TYPE_CONFIRMED_PUSH = 0x07

MAX_UINTVAR_BYTES = 5
MAX_UINTVAR_VALUE = 0xFFFFFFFF


class WSPParseError(ValueError):
    """Raised when a WSP PDU has an invalid structure."""


@dataclass(frozen=True)
class ParsedWSPPush:
    transaction_id: int
    pdu_type: int
    header_length: int
    header: bytes
    body: bytes


def decode_uintvar(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a WSP unsigned variable-length integer safely."""

    if not isinstance(data, bytes):
        raise WSPParseError("Input must be bytes.")

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise WSPParseError("Offset must be an integer.")

    if offset < 0 or offset >= len(data):
        raise WSPParseError("Uintvar is missing or offset is invalid.")

    value = 0

    for index in range(MAX_UINTVAR_BYTES):
        position = offset + index

        if position >= len(data):
            raise WSPParseError("Uintvar is truncated.")

        octet = data[position]

        if index == 0 and octet == 0x80:
            raise WSPParseError("Uintvar is not minimally encoded.")

        value = (value << 7) | (octet & 0x7F)

        if value > MAX_UINTVAR_VALUE:
            raise WSPParseError("Uintvar exceeds the 32-bit limit.")

        if not octet & 0x80:
            return value, position + 1

    raise WSPParseError("Uintvar exceeds five bytes.")


def parse_wsp_push_pdu(data: bytes) -> ParsedWSPPush:
    """Parse the outer framing of a WSP Push PDU."""

    if not isinstance(data, bytes):
        raise WSPParseError("WSP PDU must be bytes.")

    if len(data) > MAX_MESSAGE_SIZE:
        raise WSPParseError("WSP PDU exceeds the maximum size.")

    if len(data) < 3:
        raise WSPParseError("WSP PDU is too short.")

    transaction_id = data[0]
    pdu_type = data[1]

    if pdu_type not in (
        WSP_PDU_TYPE_PUSH,
        WSP_PDU_TYPE_CONFIRMED_PUSH,
    ):
        raise WSPParseError("Unsupported WSP Push PDU type.")

    header_length, header_start = decode_uintvar(data, 2)

    available_length = len(data) - header_start

    if header_length > available_length:
        raise WSPParseError(
            "Declared header length exceeds available PDU data."
        )

    header_end = header_start + header_length

    return ParsedWSPPush(
        transaction_id=transaction_id,
        pdu_type=pdu_type,
        header_length=header_length,
        header=data[header_start:header_end],
        body=data[header_end:],
    )
