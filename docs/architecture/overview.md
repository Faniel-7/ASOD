# ASOD Architecture Overview

**Version:** 0.2
**Status:** Implemented local prototype

## 1. Purpose and boundary

ASOD is a defensive local service that inspects supported synthetic binary SMS and WAP Push inputs. It parses message structures, validates them, applies detection rules, and returns an explainable processing decision.

The prototype does not connect to a mobile operator network or deliver messages to subscribers.

## 2. High-level processing flow

```text
Synthetic message request
          |
          v
FastAPI request validation
          |
          v
Base64 decoding and message construction
          |
          v
Message parser and input bounds checks
          |
          v
Structural validation
          |
          v
General detection engine
          |
          v
Filtering policy
          |
          +------ binary_sms ------> ALLOW / REJECT / REVIEW
          |
          +------ wap_push -------> WSP Push parser
                                      |
                                      v
                               WSP header semantics
                                      |
                                      v
                               WSP/SI detection
                                      |
                                      v
                                    REVIEW
```

The WAP Push path returns `REJECT` when WSP framing or parsing fails. A structurally parsed WAP Push message currently returns `REVIEW`, including when its SI document passes the implemented SI checks, because deeper security inspection remains pending.

## 3. Components

### 3.1 API layer

`backend/api/main.py` exposes:

- `GET /health`
- `POST /messages/process`

Pydantic request models enforce field types, reject unexpected fields, and limit the encoded content field. The endpoint decodes Base64 and constructs a synthetic message for the processing service.

### 3.2 Message model and parser

`security/parsers/message.py` defines the supported message types and maximum message size. The parser checks the message type, content type, declared length, actual length, and size boundary before downstream processing.

Supported message type identifiers:

- `binary_sms`
- `wap_push`

### 3.3 Structural validator

`security/validators/validator.py` validates parsed message structures and distinguishes invalid structures from unsupported parsed message types. Invalid structures are rejected; unsupported structures are handled conservatively.

### 3.4 Detection engine

`security/detection/engine.py` creates structured findings with a code, description, severity, and category. It also deduplicates findings and formats them consistently for policy and processing output.

The WSP-specific detector in `security/detection/wsp_engine.py` identifies conditions that the current implementation cannot fully inspect, including unrecognized media types, uninspected parameters, charsets, and header code pages.

### 3.5 Filtering policy

`security/filtering/policy.py` maps validation and detection results to:

- `ALLOW`
- `REJECT`
- `REVIEW`

The policy is conservative. Findings that require attention lead to `REVIEW`; validation failures lead to `REJECT`. An `ALLOW` decision means only that the implemented checks passed.

### 3.6 WSP parser

The WSP parsing modules inspect Push framing, Content-Type, parameters, header fields, and selected registered header semantics. Unknown fields are not automatically treated as malicious merely because they are unknown; unsupported semantics are preserved or routed to review where applicable.

### 3.7 WBXML and SI inspection

The WBXML parser validates the header and performs bounded generic token-stream inspection. The SI parser applies the supported Service Indication vocabulary and validates the implemented document structure, attributes, text, and packed date values.

This is a deliberately bounded profile, not a complete WBXML grammar or full implementation of all possible SI documents and extensions.

### 3.8 Frontend

`frontend/` contains a React + Vite dashboard. It submits synthetic message data to the API and displays decisions, reasons, local history, findings, status, and summary information.

History is browser-local. The API currently returns decision and textual reasons, not structured severity/category fields; the dashboard therefore does not fabricate severity/category statistics.

### 3.9 Simulator and tests

`integrations/simulators/` provides synthetic input support. Tests are organized into unit, integration, and property-based robustness suites.

## 4. Decision semantics

| Decision | Current meaning |
|---|---|
| `ALLOW` | Current validation and detection checks passed for the message path. |
| `REJECT` | The message failed required parsing or validation. |
| `REVIEW` | The message is unsupported, has non-informational findings, or needs further inspection. |

For WAP Push, successful structural parsing still results in `REVIEW` until the remaining content-inspection and policy work is complete.

## 5. Security design principles

- Bound input sizes and parser work.
- Check lengths and offsets before reading.
- Keep parsing, validation, detection, and policy separate.
- Preserve explainable reasons for decisions.
- Avoid rejecting every binary message by default.
- Treat unsupported structures conservatively.
- Do not claim that a successful parse proves content safety.
- Use synthetic data for development and testing.

## 6. Prototype limitations

The prototype is not a production gateway. The parsers do not implement every protocol extension, code page, charset, header semantic, or WBXML feature. Some unsupported structures are intentionally routed to review. Real operator integration would require authorization, architecture-specific adapters, performance evaluation, false-positive analysis, monitoring, and rollback planning.
