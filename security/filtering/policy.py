from dataclasses import dataclass
from enum import Enum

from security.detection.engine import (
    FindingSeverity,
    deduplicate_findings,
    detect_message,
    format_finding,
)
from security.parsers.parser import ParsedMessage
from security.validators.validator import (
    MessageValidationError,
    UnsupportedParsedMessageType,
    validate_message,
)


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    REJECT = "REJECT"
    REVIEW = "REVIEW"


@dataclass(frozen=True)
class FilterResult:
    decision: PolicyDecision
    reasons: tuple[str, ...]


def apply_filtering_policy(message: ParsedMessage) -> FilterResult:
    try:
        validate_message(message)
    except UnsupportedParsedMessageType as error:
        return FilterResult(
            decision=PolicyDecision.REVIEW,
            reasons=(str(error),),
        )
    except MessageValidationError as error:
        return FilterResult(
            decision=PolicyDecision.REJECT,
            reasons=(str(error),),
        )

    findings = deduplicate_findings(detect_message(message))
    review_findings = [
        finding for finding in findings if finding.severity != FindingSeverity.INFO
    ]

    if review_findings:
        return FilterResult(
            decision=PolicyDecision.REVIEW,
            reasons=tuple(format_finding(finding) for finding in findings),
        )

    if findings:
        return FilterResult(
            decision=PolicyDecision.ALLOW,
            reasons=tuple(format_finding(finding) for finding in findings),
        )

    return FilterResult(
        decision=PolicyDecision.ALLOW,
        reasons=("Message passed validation and detection.",),
    )
