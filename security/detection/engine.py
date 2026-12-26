from dataclasses import dataclass
from enum import Enum

from security.parsers.message import MAX_MESSAGE_SIZE
from security.parsers.parser import ParsedMessage

REVIEW_SIZE_THRESHOLD = int(MAX_MESSAGE_SIZE * 0.90)


class FindingSeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class FindingCategory(str, Enum):
    CONTENT = "CONTENT"
    RESOURCE = "RESOURCE"
    PROTOCOL = "PROTOCOL"


@dataclass(frozen=True)
class DetectionFinding:
    code: str
    description: str
    severity: FindingSeverity = FindingSeverity.INFO
    category: FindingCategory = FindingCategory.CONTENT


def deduplicate_findings(
    findings: list[DetectionFinding],
) -> list[DetectionFinding]:
    """Remove identical findings while preserving their original order."""
    unique = []
    seen = set()

    for finding in findings:
        identity = (
            finding.code,
            finding.description,
            finding.severity,
            finding.category,
        )
        if identity not in seen:
            seen.add(identity)
            unique.append(finding)

    return unique


def format_finding(finding: DetectionFinding) -> str:
    """Format a detection finding consistently for policy and pipeline results."""
    return (
        f"[{finding.code}] "
        f"{finding.severity.value}/{finding.category.value}: "
        f"{finding.description}"
    )


def detect_message(message: ParsedMessage) -> list[DetectionFinding]:
    findings = []

    if not message.content:
        findings.append(
            DetectionFinding(
                code="EMPTY_CONTENT",
                description="Message contains no content.",
                severity=FindingSeverity.LOW,
                category=FindingCategory.CONTENT,
            )
        )

    if message.length >= REVIEW_SIZE_THRESHOLD:
        findings.append(
            DetectionFinding(
                code="NEAR_SIZE_LIMIT",
                description="Message is close to the maximum allowed size.",
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.RESOURCE,
            )
        )

    return findings
