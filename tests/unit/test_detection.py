from security.detection.engine import (
    DetectionFinding,
    FindingCategory,
    FindingSeverity,
    detect_message,
)
from security.parsers.message import MAX_MESSAGE_SIZE
from security.parsers.parser import ParsedMessage


def test_normal_message_has_no_findings():
    message = ParsedMessage("binary_sms", b"hello", 5)

    assert detect_message(message) == []


def test_empty_message_is_flagged():
    message = ParsedMessage("binary_sms", b"", 0)

    findings = detect_message(message)

    assert len(findings) == 1
    assert findings[0].code == "EMPTY_CONTENT"
    assert findings[0].severity == FindingSeverity.LOW
    assert findings[0].category == FindingCategory.CONTENT


def test_message_near_size_limit_is_flagged():
    content = b"A" * MAX_MESSAGE_SIZE
    message = ParsedMessage("binary_sms", content, len(content))

    findings = detect_message(message)

    finding = next(finding for finding in findings if finding.code == "NEAR_SIZE_LIMIT")
    assert finding.severity == FindingSeverity.MEDIUM
    assert finding.category == FindingCategory.RESOURCE


def test_message_below_size_threshold_is_not_flagged():
    content = b"A" * 100
    message = ParsedMessage("binary_sms", content, len(content))

    assert detect_message(message) == []


def test_duplicate_findings_are_removed_in_original_order():
    from security.detection.engine import deduplicate_findings

    first = DetectionFinding(
        code="DUPLICATE",
        description="Same observation.",
        severity=FindingSeverity.MEDIUM,
        category=FindingCategory.CONTENT,
    )
    second = DetectionFinding(
        code="DIFFERENT",
        description="Different observation.",
        severity=FindingSeverity.LOW,
        category=FindingCategory.PROTOCOL,
    )

    assert deduplicate_findings([first, second, first]) == [first, second]


def test_same_code_with_different_description_is_preserved():
    from security.detection.engine import deduplicate_findings

    first = DetectionFinding(code="SHARED", description="First observation.")
    second = DetectionFinding(code="SHARED", description="Second observation.")

    assert deduplicate_findings([first, second]) == [first, second]
