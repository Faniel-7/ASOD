from security.detection.engine import (
    deduplicate_findings,
    format_finding,
)
from security.detection.wsp_engine import detect_wsp_message
from security.filtering.policy import (
    FilterResult,
    PolicyDecision,
    apply_filtering_policy,
)
from security.parsers.message import SyntheticMessage
from security.parsers.parser import MessageParseError, parse_message
from security.parsers.wsp_message import (
    WSPMessageParseError,
    parse_wsp_push_message,
)


def process_message(message: SyntheticMessage) -> FilterResult:
    try:
        parsed_message = parse_message(message)
    except MessageParseError as error:
        return FilterResult(
            decision=PolicyDecision.REJECT,
            reasons=(str(error),),
        )

    general_result = apply_filtering_policy(parsed_message)

    if general_result.decision == PolicyDecision.REJECT:
        return general_result

    if parsed_message.message_type != "wap_push":
        return general_result

    try:
        wsp_message = parse_wsp_push_message(parsed_message.content)
    except WSPMessageParseError as error:
        return FilterResult(
            decision=PolicyDecision.REJECT,
            reasons=(f"Invalid WSP Push structure: {error}",),
        )

    reasons = list(general_result.reasons)

    reasons.extend(
        format_finding(finding)
        for finding in deduplicate_findings(detect_wsp_message(wsp_message))
    )
    reasons.append("WSP structure is valid; security inspection is pending.")

    return FilterResult(
        decision=PolicyDecision.REVIEW,
        reasons=tuple(reasons),
    )
