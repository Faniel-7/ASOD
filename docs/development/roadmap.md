# ASOD Development Roadmap

**Project:** ASOD
**Version:** 0.2
**Status:** Core prototype, dashboard, documentation, and final verification completed

## 1. Project goal

Build a defensive local prototype that safely processes synthetic binary SMS and WAP Push structures, identifies malformed or incompletely inspected content, and returns explainable `ALLOW`, `REJECT`, or `REVIEW` decisions.

The project does not connect to real telecom infrastructure or send real SMS messages.

## 2. Completed implementation areas

### Foundation and message pipeline
- Synthetic message model and supported message-type handling.
- Input size and declared-length checks.
- Structural validation.
- General detection and filtering policy.
- Synthetic simulator and automated tests.

### WSP and WBXML inspection
- WSP Push framing parser.
- Content-Type and parameter parsing.
- Header-field parsing and selected header semantic validation.
- WBXML header parsing and bounded generic token inspection.
- SI vocabulary and SI document/attribute inspection.
- WSP-specific detection findings and integration into the message-processing service.

### API and frontend
- FastAPI health and message-processing endpoints.
- Strict request validation and Base64 handling.
- React + Vite dashboard.
- Analysis results, browser-local history, findings, status, summary views, and responsive navigation.

## 3. Current decision behavior

- Malformed requests or structures can be rejected.
- Supported binary SMS inputs can be allowed when they pass current checks.
- Unsupported or uncertain structures are sent to review.
- Structurally valid WAP Push messages remain `REVIEW` while deeper security inspection is pending.

## 4. Remaining prototype tasks

1. Complete and review the project README and documentation.
2. Verify documentation against the current implementation.
3. Run Ruff, the full pytest suite, and the frontend production build.
4. Perform final local API and dashboard checks.
5. Review repository cleanliness and ensure generated or temporary files are excluded.

## 5. Beyond the prototype

The following are future work and are not completion requirements for the current local prototype:

- Deeper security inspection of supported WAP Push content.
- Broader protocol, charset, and code-page coverage.
- Structured finding data in the public API.
- Persistent server-side history and audit logging.
- Production authentication and authorization.
- Operator-specific gateway integration.
- Performance, availability, and false-positive evaluation.
- Shadow-mode operator pilot and controlled rollout.

## 6. Completion criteria

The local prototype is ready for final demonstration when:

- Supported synthetic inputs are processed within configured bounds.
- Malformed inputs are handled safely.
- API decisions and reasons are returned consistently.
- The frontend communicates with the local API.
- Unit, integration, and property-based tests pass.
- Ruff reports no issues.
- The frontend production build succeeds.
- Documentation accurately describes capabilities and limitations.

Passing these criteria does not make ASOD a production telecom security system.
