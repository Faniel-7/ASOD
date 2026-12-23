from security.filtering.policy import (
    FilterResult,
    PolicyDecision,
    apply_filtering_policy,
)
from security.parsers.message import SyntheticMessage
from security.parsers.parser import MessageParseError, parse_message


def process_message(message: SyntheticMessage) -> FilterResult:
    try:
        parsed_message = parse_message(message)
    except MessageParseError as error:
        return FilterResult(
            decision=PolicyDecision.REJECT,
            reasons=(str(error),),
        )

    return apply_filtering_policy(parsed_message)
