# ASOD Threat Model

**Project:** ASOD
**Version:** 0.2
**Status:** Local defensive prototype

## 1. Purpose

ASOD is a defensive prototype for examining supported binary SMS and WAP Push message structures. It applies bounded parsing, structural validation, detection, and conservative filtering decisions to synthetic inputs.

The prototype is not connected to a telecom network and does not deliver messages.

## 2. Security problem

Malformed or unsupported message structures can trigger failures in software that processes them. Potential impacts include processing errors, service instability, and disruption to message handling. These are possible impacts, not claims that every malformed message causes harm.

## 3. Assets and security objectives

Assets include:

- Availability and stability of message-processing services.
- Integrity and explainability of filtering decisions.
- Confidentiality of message content and metadata.
- Availability of the ASOD processing service.

Security objectives:

- Bound input size and parser work.
- Check lengths and offsets before reading.
- Fail safely on malformed input.
- Separate parsing, validation, detection, and policy.
- Avoid unnecessary storage of message content.
- Keep decisions explainable.
- Avoid rejecting all binary messages by default.

## 4. Threat inputs

The implementation is designed to handle defensive test cases involving:

- Truncated or malformed message structures.
- Inconsistent declared and actual lengths.
- Unsupported message types and protocol structures.
- Unexpected field values and malformed encodings.
- Oversized inputs.
- Excessive parser work or nesting.
- Unexpected parser and validation errors.

## 5. Trust boundaries and flow

```text
Synthetic client input
        |
        v
FastAPI schema validation
        |
        v
Base64 decoding and message construction
        |
        v
Bounded parsing
        |
        v
Structural validation
        |
        v
Detection
        |
        v
Filtering decision
```

For WAP Push, the pipeline additionally parses WSP framing, Content-Type, selected headers, and supported SI/WBXML structures.

## 6. Current controls

- Strict API field types and rejection of unexpected fields.
- Base64 decoding with validation.
- Maximum decoded message size.
- Declared-length and actual-length consistency checks.
- Bounded WSP and WBXML parsing.
- Limits on selected WBXML resources, including string-table size, token count, inline-string size, and nesting depth.
- SI attribute and document structure checks for the implemented SI profile.
- Structured detection findings and conservative policy decisions.
- Unit, integration, and property-based tests.

## 7. Decision policy

- `REJECT` is used for malformed input or failed required validation.
- `REVIEW` is used for unsupported or incompletely inspected structures and findings requiring attention.
- `ALLOW` means only that the checks currently implemented for that message path passed.

Structurally valid WAP Push messages currently remain `REVIEW`, because successful parsing is not equivalent to completed security inspection.

## 8. Scope and exclusions

Included:

- Local API processing of synthetic inputs.
- `binary_sms` and `wap_push` message types.
- WSP Push framing and selected header inspection.
- WBXML header and bounded token inspection.
- A supported WAP SI vocabulary/document profile.
- Detection and filtering decisions.
- Automated tests and local dashboard.

Excluded:

- Real SMS transmission or reception.
- Testing against real mobile phones.
- Connection to operator networks or production gateways.
- Exploit reproduction or payload delivery.
- Complete implementation of all WSP, WBXML, SI, charset, and extension behavior.
- Production deployment or production-grade operational guarantees.

## 9. Known limitations and residual risks

- Some WSP header code pages and reserved fields are not semantically inspected.
- Unknown media types and Content-Type parameters may require review.
- Non-UTF-8 WBXML charsets are not fully inspected.
- Generic WBXML inspection intentionally does not support every construct, including some attribute and processing-instruction handling.
- SI inspection implements a bounded profile and does not provide complete XML/DTD validation or full URI validation.
- WAP Push content remains `REVIEW` pending deeper inspection.
- The API does not expose structured finding severity/category fields.
- Automated tests do not prove protection against every implementation defect or protocol edge case.

## 10. Future risk-reduction work

Before broader use, the project needs additional protocol coverage, review of parser limitations, authorized representative test data, false-positive measurement, operational monitoring, privacy review, and operator-specific integration design.

## 11. Safety rule

Development and testing must remain defensive and use synthetic data. Do not construct or transmit exploit payloads, test real phones, or perform unauthorized telecom network testing.
