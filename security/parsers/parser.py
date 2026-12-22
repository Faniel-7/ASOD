from dataclasses import dataclass

from security.parsers.message import (
    MAX_MESSAGE_SIZE,
    SUPPORTED_MESSAGE_TYPES,
    SyntheticMessage,
)


class MessageParseError(ValueError):
    """Raised when a synthetic message is structurally invalid."""


class UnsupportedMessageType(MessageParseError):
    """Raised when the message format is not supported."""


@dataclass(frozen=True)
class ParsedMessage:
    message_type: str
    content: bytes
    length: int


def parse_message(message: SyntheticMessage) -> ParsedMessage:
    if not isinstance(message, SyntheticMessage):
        raise MessageParseError("Invalid message object.")

    if not isinstance(message.message_type, str):
        raise UnsupportedMessageType("Invalid message type.")

    if message.message_type not in SUPPORTED_MESSAGE_TYPES:
        raise UnsupportedMessageType("Unsupported message type.")

    if not isinstance(message.content, bytes):
        raise MessageParseError("Message content must be bytes.")

    if isinstance(message.declared_length, bool) or not isinstance(
        message.declared_length, int
    ):
        raise MessageParseError("Declared length must be an integer.")

    if message.declared_length < 0:
        raise MessageParseError("Declared length cannot be negative.")

    actual_length = len(message.content)

    if actual_length > MAX_MESSAGE_SIZE:
        raise MessageParseError("Message exceeds the maximum allowed size.")

    if message.declared_length != actual_length:
        raise MessageParseError("Declared length does not match actual length.")

    return ParsedMessage(
        message_type=message.message_type,
        content=message.content,
        length=actual_length,
    )
