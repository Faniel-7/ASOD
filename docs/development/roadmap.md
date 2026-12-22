# ASOD Development Roadmap

**Version:** 0.1
**Project:** ASOD
**Development target:** 7-day prototype sprint

## 1. Project Goal

Build a defensive prototype that safely processes synthetic binary SMS and WAP Push message structures, identifies malformed or unsupported structures, and produces explainable filtering decisions.

The prototype will not connect to real telecom infrastructure or send real SMS messages.

## 2. Seven-Day Development Plan

### Day 1 — Research and Design
- Define the security problem and scope.
- Document the threat model.
- Define the architecture and processing flow.
- Confirm filtering outcomes and safety boundaries.

### Day 2 — Input Model and Parser
- Define a safe synthetic message representation.
- Implement basic input and size checks.
- Build a parser with strict boundary checks.
- Add initial parser tests.

### Day 3 — Structural Validator
- Validate required fields and supported structures.
- Detect inconsistent or invalid structures.
- Handle unsupported formats safely.
- Add validator tests.

### Day 4 — Detection and Filtering
- Implement defensive detection rules.
- Add explainable findings.
- Implement ALLOW, REJECT, and REVIEW decisions.
- Test valid, malformed, and unsupported inputs.

### Day 5 — Testing and Simulator
- Build synthetic test cases.
- Add property-based tests with Hypothesis.
- Test unexpected and malformed inputs.
- Build a local simulator for the processing flow.

### Day 6 — Integration and Optional API
- Connect the parser, validator, detection engine, and filtering policy.
- Add integration tests.
- Build a local API with FastAPI if time permits.
- Check error handling and service stability.

### Day 7 — Final Review and Demonstration
- Run the complete test suite.
- Fix important issues.
- Review code quality with Ruff.
- Document how to run the prototype.
- Prepare a demonstration using synthetic inputs.

## 3. Initial Deliverables

The seven-day sprint aims to produce:

- A working defensive processing engine.
- Safe parsing and structural validation.
- Detection and filtering decisions.
- Automated unit and integration tests.
- Property-based robustness tests.
- A synthetic message simulator.
- Basic project documentation.
- A local API if time permits.

A dashboard is optional and is not required for the core prototype.

## 4. Technology Stack

- Python: core implementation.
- FastAPI: optional local API.
- Pydantic: data validation.
- pytest: automated tests.
- Hypothesis: property-based testing.
- Ruff: code quality checks.
- Git and GitHub: version control.

## 5. Safety Boundaries

- Use synthetic data only.
- Do not send real SMS messages.
- Do not test against real phones or telecom networks.
- Do not recreate or distribute exploit payloads.
- Do not assume all binary SMS or WAP Push messages are malicious.
- Unsupported or uncertain structures should be sent to REVIEW.
- Keep processing bounded and fail safely.

## 6. Beyond the Prototype

The following are outside the seven-day sprint:

- Production telecom integration.
- Operator-specific gateway adapters.
- High-availability deployment.
- Production monitoring and alerting.
- Full administrator dashboard.
- Controlled operator pilot.

These require further engineering, testing, and operator authorization.

## 7. Completion Criteria

The prototype is considered complete when:

- Supported synthetic inputs can be processed safely.
- Malformed inputs do not crash the processing service.
- Oversized inputs are handled safely.
- Unsupported formats produce REVIEW decisions.
- Valid supported inputs are not automatically rejected.
- Filtering decisions include clear reasons.
- Automated tests pass.
- The demonstration runs locally without real network traffic.
