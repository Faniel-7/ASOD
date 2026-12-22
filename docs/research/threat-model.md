# ASOD Threat Model

**Project:** ASOD  
**Version:** 0.1  
**Status:** Initial prototype design

## 1. Purpose

ASOD is a defensive telecom security service designed to identify and handle malformed or potentially dangerous binary SMS and WAP Push messages before they reach subscribers.

The prototype will focus on safe parsing, structural validation, detection, and filtering decisions.

## 2. Security Problem

Malformed message structures can expose weaknesses in message-processing software.

Potential consequences include:
- Telephony service instability.
- Message-processing failures.
- Repeated application or service crashes.
- Disruption to subscriber communication.

ASOD aims to reduce these risks by checking message structure before delivery.

These are potential security impacts, not claims that every malformed message causes them.

## 3. Assets to Protect

- Subscriber communication availability.
- Telecom message-processing infrastructure.
- Message-processing service stability.
- Integrity of filtering decisions.
- Confidentiality of message content and metadata.
- Availability of ASOD itself.

## 4. Threat Sources

The prototype considers:
- Malformed or truncated binary messages.
- Inconsistent length information.
- Unsupported message structures.
- Unexpected field values.
- Excessively large inputs.
- Inputs designed to consume excessive processing resources.
- Unexpected parser and validator errors.

## 5. Trust Boundaries

The intended processing flow is:

Synthetic input
    |
    v
Input size and format checks
    |
    v
Parser
    |
    v
Structural validator
    |
    v
Detection engine
    |
    v
Filtering policy
    |
    v
Decision: ALLOW / REJECT / REVIEW

The prototype uses synthetic inputs only. It does not connect to a real telecom network.

## 6. Security Requirements

ASOD should:

1. Reject inputs that exceed configured size limits.
2. Check boundaries before reading data.
3. Never trust an input-provided length without validation.
4. Avoid allocations based on unchecked input values.
5. Handle malformed input without crashing.
6. Return clear and consistent validation errors.
7. Distinguish malformed messages from supported, structurally valid messages.
8. Avoid blocking all binary SMS or WAP Push traffic.
9. Keep parsing separate from detection and filtering policy.
10. Record decisions without unnecessarily storing private message content.

## 7. Prototype Scope

Included:
- Synthetic message representation.
- Safe parser.
- Structural validator.
- Detection rules.
- Filtering decisions.
- Unit and property-based tests.
- Local simulator.
- Basic API if time permits.

Not included:
- Sending real SMS messages.
- Testing against real mobile phones.
- Connecting to a mobile operator network.
- Reproducing a known exploit.
- Claiming compatibility with every telecom protocol implementation.
- Production deployment.

## 8. Assumptions and Limitations

- Initial tests use a synthetic format, not a real SMS PDU or WAP Push wire-format implementation.
- Passing prototype tests does not prove protection against every vulnerability.
- Real operator integration requires architecture review and authorized access.
- A future deployment must account for latency, availability, false positives, privacy, and rollback.

## 9. Main Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Malformed input crashes the parser | Defensive parsing and automated tests |
| Excessively large input consumes resources | Explicit size and processing limits |
| Valid messages are incorrectly rejected | Separate validation from filtering policy |
| Detection produces false positives | Review decisions and test legitimate synthetic cases |
| Sensitive content is logged | Minimize content collection and retention |
| Prototype is mistaken for production protection | Document limitations clearly |

## 10. Initial Acceptance Criteria

The first prototype should demonstrate that:

- Valid synthetic inputs can be parsed.
- Invalid synthetic inputs are handled safely.
- Truncated and inconsistent structures are detected.
- Oversized inputs are rejected safely.
- Parser errors do not terminate the service.
- Valid inputs are not automatically rejected.
- Filtering decisions are explainable and testable.

## 11. Safety Rule

All development and testing must remain defensive and use synthetic data.

No exploit payload construction, real-world attack transmission, or unauthorized network testing is permitted.
