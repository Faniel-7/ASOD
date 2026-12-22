# ASOD Architecture Overview

**Version:** 0.1
**Status:** Initial prototype architecture

## 1. Overview

ASOD is a defensive telecom security service that examines binary SMS and WAP Push message structures before delivery.

The initial implementation is a local prototype using synthetic inputs. It does not connect to real telecom infrastructure.

## 2. Main Processing Flow

Synthetic Input
      |
      v
Input Size and Format Checks
      |
      v
Parser
      |
      v
Structural Validator
      |
      v
Detection Engine
      |
      v
Filtering Policy
      |
      v
ALLOW / REJECT / REVIEW

## 3. Main Components

### 3.1 Input Layer

Receives synthetic message records for testing.

Responsibilities:
- Accept test inputs.
- Apply input size limits.
- Reject inputs that cannot be safely processed.

### 3.2 Parser

Converts supported synthetic input into structured data.

Responsibilities:
- Read fields safely.
- Check boundaries before reading.
- Avoid trusting unchecked lengths.
- Return controlled parsing errors.

### 3.3 Validator

Checks whether parsed structures satisfy the expected format rules.

Responsibilities:
- Check required fields.
- Check field types and values.
- Detect inconsistent lengths.
- Identify unsupported structures.

### 3.4 Detection Engine

Evaluates validated structures for suspicious or malformed characteristics.

Responsibilities:
- Apply defensive detection rules.
- Identify structural anomalies.
- Explain which rule triggered a finding.

### 3.5 Filtering Policy

Decides what should happen to each message.

Possible outcomes:

- ALLOW: The message passes the configured checks.
- REJECT: The message violates a defined security rule.
- REVIEW: The message is unsupported, uncertain, or requires further inspection.

### 3.6 Simulator

Provides synthetic inputs to test the complete processing flow without sending real messages.

### 3.7 API

A future component that exposes the processing engine through a local HTTP interface.

It will be added after the core engine works.

### 3.8 Dashboard

A future web interface for authorized operator administrators.

Possible information:
- Message processing statistics.
- ALLOW, REJECT, and REVIEW counts.
- Detection alerts.
- Service health.
- Decision logs.

The dashboard is not part of the initial core engine.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Core engine | Python |
| API | FastAPI |
| Data validation | Pydantic |
| Unit testing | pytest |
| Property-based testing | Hypothesis |
| Code quality | Ruff |
| Future dashboard | React and TypeScript |
| Future database | PostgreSQL |

## 5. Initial Repository Components

- security/parsers: parsing logic.
- security/validators: structural validation.
- security/detection: detection rules.
- security/filtering: filtering decisions.
- integrations/simulators: synthetic test inputs.
- backend/api: future HTTP API.
- tests/unit: component tests.
- tests/integration: processing-flow tests.
- tests/fuzzing: robustness and property-based tests.
- docs: project documentation.

## 6. Security Principles

- Fail safely when input cannot be processed.
- Validate lengths before accessing data.
- Keep parsing separate from filtering decisions.
- Do not automatically reject every binary message.
- Keep resource consumption bounded.
- Minimize sensitive data collection.
- Make decisions explainable and testable.

## 7. Future Operator Integration

Real telecom integration is outside the initial prototype.

It requires:
- Operator authorization.
- Review of the operator's network architecture.
- An approved integration interface.
- Passive or shadow-mode evaluation before enforcement.
- Performance and false-positive testing.
- High availability and rollback planning.

ASOD must not assume that every operator exposes the same message-processing interface.

## 8. Prototype Boundary

The first version demonstrates safe processing of synthetic message structures.

It does not claim to be a production-ready telecom gateway or a complete implementation of SMS/WAP Push standards.
