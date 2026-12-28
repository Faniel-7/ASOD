import pytest

from integrations.simulators.simulator import create_synthetic_messages
from security.filtering.policy import (
    PolicyDecision,
    apply_filtering_policy,
)
from security.parsers.parser import MessageParseError, parse_message


def test_simulator_scenarios():
    expected_decisions = {
        "Normal message": PolicyDecision.ALLOW,
        "Empty message": PolicyDecision.REVIEW,
        "Near size limit": PolicyDecision.REVIEW,
    }

    messages = create_synthetic_messages()

    for name, message in messages:
        if name == "Inconsistent length":
            with pytest.raises(MessageParseError):
                parse_message(message)
            continue

        parsed = parse_message(message)
        result = apply_filtering_policy(parsed)

        assert result.decision == expected_decisions[name]


def test_unsupported_message_type_is_handled_safely():
    from security.parsers.message import SyntheticMessage

    message = SyntheticMessage("unsupported", b"example", 7)

    with pytest.raises(MessageParseError):
        parse_message(message)


def test_invalid_message_does_not_reach_filtering():
    from security.parsers.message import SyntheticMessage

    message = SyntheticMessage("binary_sms", b"example", 20)

    with pytest.raises(MessageParseError):
        parsed = parse_message(message)
        apply_filtering_policy(parsed)
