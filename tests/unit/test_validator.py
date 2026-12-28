import pytest

from security.parsers.parser import ParsedMessage
from security.validators.validator import (
    MessageValidationError,
    UnsupportedParsedMessageType,
    validate_message,
)


def test_valid_binary_sms():
    message = ParsedMessage("binary_sms", b"hello", 5)
    assert validate_message(message) is True


def test_valid_wap_push():
    message = ParsedMessage("wap_push", b"hello", 5)
    assert validate_message(message) is True


def test_unsupported_message_type():
    message = ParsedMessage("unknown", b"hello", 5)

    with pytest.raises(UnsupportedParsedMessageType):
        validate_message(message)


def test_invalid_message_object():
    with pytest.raises(MessageValidationError):
        validate_message("not a parsed message")


def test_content_must_be_bytes():
    message = ParsedMessage("binary_sms", "hello", 5)

    with pytest.raises(MessageValidationError):
        validate_message(message)


def test_negative_length():
    message = ParsedMessage("binary_sms", b"hello", -1)

    with pytest.raises(MessageValidationError):
        validate_message(message)


def test_boolean_length():
    message = ParsedMessage("binary_sms", b"hello", True)

    with pytest.raises(MessageValidationError):
        validate_message(message)


def test_length_mismatch():
    message = ParsedMessage("binary_sms", b"hello", 10)

    with pytest.raises(MessageValidationError):
        validate_message(message)


def test_oversized_message():
    content = b"A" * 4097
    message = ParsedMessage("binary_sms", content, 4097)

    with pytest.raises(MessageValidationError):
        validate_message(message)


def test_non_integer_length():
    message = ParsedMessage("binary_sms", b"hello", 5.5)

    with pytest.raises(MessageValidationError):
        validate_message(message)
