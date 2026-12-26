from security.parsers.message import (
    MAX_MESSAGE_SIZE,
    SUPPORTED_MESSAGE_TYPES,
)
from security.parsers.parser import ParsedMessage


class MessageValidationError(ValueError):
    """Raised when a parsed message fails validation."""


class UnsupportedParsedMessageType(MessageValidationError):
    """Raised when a parsed message has an unsupported type."""


def validate_message(message: ParsedMessage) -> bool:
    if not isinstance(message, ParsedMessage):
        raise MessageValidationError("Invalid parsed message object.")

    if not isinstance(message.message_type, str):
        raise UnsupportedParsedMessageType("Invalid message type.")

    if message.message_type not in SUPPORTED_MESSAGE_TYPES:
        raise UnsupportedParsedMessageType("Unsupported message type.")

    if not isinstance(message.content, bytes):
        raise MessageValidationError("Message content must be bytes.")

    if isinstance(message.length, bool) or not isinstance(message.length, int):
        raise MessageValidationError("Message length must be an integer.")

    if message.length < 0:
        raise MessageValidationError("Message length cannot be negative.")

    if message.length > MAX_MESSAGE_SIZE:
        raise MessageValidationError("Message exceeds the maximum allowed size.")

    if message.length != len(message.content):
        raise MessageValidationError(
            "Declared message length does not match actual content length."
        )

    return True
