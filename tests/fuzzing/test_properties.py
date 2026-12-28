import pytest
from hypothesis import given
from hypothesis import strategies as st

from security.filtering.policy import (
    PolicyDecision,
    apply_filtering_policy,
)
from security.parsers.message import (
    MAX_MESSAGE_SIZE,
    SyntheticMessage,
)
from security.parsers.parser import (
    MessageParseError,
    parse_message,
)
from security.validators.validator import validate_message


@given(content=st.binary(max_size=MAX_MESSAGE_SIZE))
def test_valid_synthetic_messages_are_parsed_and_validated(content):
    message = SyntheticMessage(
        message_type="binary_sms",
        content=content,
        declared_length=len(content),
    )

    parsed = parse_message(message)

    assert parsed.content == content
    assert parsed.length == len(content)
    assert validate_message(parsed) is True


@given(
    content=st.binary(max_size=MAX_MESSAGE_SIZE),
    declared_length=st.integers(
        min_value=-1,
        max_value=MAX_MESSAGE_SIZE + 1,
    ),
)
def test_inconsistent_lengths_are_rejected(content, declared_length):
    message = SyntheticMessage(
        message_type="binary_sms",
        content=content,
        declared_length=declared_length,
    )

    if declared_length == len(content):
        parsed = parse_message(message)
        assert validate_message(parsed) is True
    else:
        with pytest.raises(MessageParseError):
            parse_message(message)


@given(content=st.binary(max_size=MAX_MESSAGE_SIZE))
def test_filtering_decision_is_consistent_for_valid_messages(content):
    message = SyntheticMessage(
        message_type="binary_sms",
        content=content,
        declared_length=len(content),
    )

    parsed = parse_message(message)
    result = apply_filtering_policy(parsed)

    if not content or len(content) >= int(MAX_MESSAGE_SIZE * 0.90):
        assert result.decision == PolicyDecision.REVIEW
    else:
        assert result.decision == PolicyDecision.ALLOW
