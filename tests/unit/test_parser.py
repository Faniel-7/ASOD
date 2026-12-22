import pytest

from security.parsers.message import SyntheticMessage
from security.parsers.parser import (
    MessageParseError,
    ParsedMessage,
    UnsupportedMessageType,
    parse_message,
)


def test_parse_valid_binary_sms():
    message = SyntheticMessage(
        message_type="binary_sms",
        content=b"hello",
        declared_length=5,
    )

    result = parse_message(message)

    assert result == ParsedMessage(
        message_type="binary_sms",
        content=b"hello",
        length=5,
    )


def test_parse_valid_wap_push():
    message = SyntheticMessage(
        message_type="wap_push",
        content=b"test",
        declared_length=4,
    )

    result = parse_message(message)

    assert result.message_type == "wap_push"
    assert result.length == 4


def test_reject_unsupported_message_type():
    message = SyntheticMessage(
        message_type="unknown",
        content=b"test",
        declared_length=4,
    )

    with pytest.raises(UnsupportedMessageType):
        parse_message(message)


def test_reject_non_bytes_content():
    message = SyntheticMessage(
        message_type="binary_sms",
        content="not bytes",
        declared_length=9,
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_negative_length():
    message = SyntheticMessage(
        message_type="binary_sms",
        content=b"test",
        declared_length=-1,
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_boolean_length():
    message = SyntheticMessage(
        message_type="binary_sms",
        content=b"test",
        declared_length=True,
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_mismatched_length():
    message = SyntheticMessage(
        message_type="binary_sms",
        content=b"hello",
        declared_length=3,
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_oversized_message():
    content = b"A" * 4097

    message = SyntheticMessage(
        message_type="binary_sms",
        content=content,
        declared_length=len(content),
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_non_integer_length():
    message = SyntheticMessage(
        message_type="binary_sms",
        content=b"test",
        declared_length="4",
    )

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_reject_invalid_message_object():
    with pytest.raises(MessageParseError):
        parse_message("not a message")
