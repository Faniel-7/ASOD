from security.detection.engine import (
    DetectionFinding,
    FindingCategory,
    FindingSeverity,
)
from security.filtering.policy import (
    PolicyDecision,
    apply_filtering_policy,
)
from security.parsers.parser import ParsedMessage


def test_normal_message_is_allowed():
    message = ParsedMessage("binary_sms", b"hello", 5)

    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.ALLOW


def test_empty_message_needs_review():
    message = ParsedMessage("binary_sms", b"", 0)

    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW


def test_unsupported_type_needs_review():
    message = ParsedMessage("unknown", b"hello", 5)

    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW


def test_invalid_length_is_rejected():
    message = ParsedMessage("binary_sms", b"hello", 10)

    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REJECT


def test_non_parsed_message_is_rejected():
    result = apply_filtering_policy("invalid")

    assert result.decision == PolicyDecision.REJECT


def test_info_finding_does_not_require_review(monkeypatch):
    finding = DetectionFinding(
        code="INFO_ONLY",
        description="Informational observation.",
        severity=FindingSeverity.INFO,
        category=FindingCategory.CONTENT,
    )
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: [finding],
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.ALLOW
    assert "[INFO_ONLY] INFO/CONTENT:" in result.reasons[0]


def test_medium_finding_requires_review(monkeypatch):
    finding = DetectionFinding(
        code="TEST_MEDIUM",
        description="Requires manual inspection.",
        severity=FindingSeverity.MEDIUM,
        category=FindingCategory.PROTOCOL,
    )
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: [finding],
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert result.reasons == (
        "[TEST_MEDIUM] MEDIUM/PROTOCOL: Requires manual inspection.",
    )


def test_multiple_findings_are_preserved_in_review_result(monkeypatch):
    findings = [
        DetectionFinding(
            code="FIRST_FINDING",
            description="First observation.",
            severity=FindingSeverity.LOW,
            category=FindingCategory.CONTENT,
        ),
        DetectionFinding(
            code="SECOND_FINDING",
            description="Second observation.",
            severity=FindingSeverity.HIGH,
            category=FindingCategory.PROTOCOL,
        ),
    ]
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: findings,
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert len(result.reasons) == 2
    assert "[FIRST_FINDING] LOW/CONTENT:" in result.reasons[0]
    assert "[SECOND_FINDING] HIGH/PROTOCOL:" in result.reasons[1]


def test_duplicate_findings_are_reported_only_once(monkeypatch):
    finding = DetectionFinding(
        code="DUPLICATE",
        description="Repeated observation.",
        severity=FindingSeverity.MEDIUM,
        category=FindingCategory.CONTENT,
    )
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: [finding, finding],
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert result.reasons == ("[DUPLICATE] MEDIUM/CONTENT: Repeated observation.",)


def test_low_finding_requires_review(monkeypatch):
    finding = DetectionFinding(
        code="TEST_LOW",
        description="Low-severity observation.",
        severity=FindingSeverity.LOW,
        category=FindingCategory.CONTENT,
    )
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: [finding],
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert "[TEST_LOW] LOW/CONTENT:" in result.reasons[0]


def test_high_finding_requires_review(monkeypatch):
    finding = DetectionFinding(
        code="TEST_HIGH",
        description="High-severity observation.",
        severity=FindingSeverity.HIGH,
        category=FindingCategory.PROTOCOL,
    )
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: [finding],
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert "[TEST_HIGH] HIGH/PROTOCOL:" in result.reasons[0]


def test_info_and_review_findings_are_both_reported(monkeypatch):
    findings = [
        DetectionFinding(
            code="INFO_NOTE",
            description="Informational observation.",
            severity=FindingSeverity.INFO,
            category=FindingCategory.CONTENT,
        ),
        DetectionFinding(
            code="REVIEW_NOTE",
            description="Requires manual inspection.",
            severity=FindingSeverity.MEDIUM,
            category=FindingCategory.PROTOCOL,
        ),
    ]
    monkeypatch.setattr(
        "security.filtering.policy.detect_message",
        lambda message: findings,
    )

    message = ParsedMessage("binary_sms", b"hello", 5)
    result = apply_filtering_policy(message)

    assert result.decision == PolicyDecision.REVIEW
    assert len(result.reasons) == 2
    assert "[INFO_NOTE] INFO/CONTENT:" in result.reasons[0]
    assert "[REVIEW_NOTE] MEDIUM/PROTOCOL:" in result.reasons[1]
