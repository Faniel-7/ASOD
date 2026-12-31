# ASOD — Anti-SMS-of-Death

ASOD is a defensive prototype for inspecting binary SMS and WAP Push message structures. It parses supported inputs, applies structural validation and detection rules, and returns one of three decisions: `ALLOW`, `REJECT`, or `REVIEW`.

The project is intended for local development and defensive evaluation with synthetic inputs. It does not connect to a mobile operator network, send SMS messages, or inspect live subscriber traffic.

## What is implemented

- Bounded input handling for synthetic message requests.
- Parsing and validation for the supported `binary_sms` and `wap_push` message types.
- WSP Push framing, Content-Type, parameter, header-field, and selected header-semantic inspection.
- WBXML header and bounded token-stream inspection.
- WAP Service Indication (SI) document and attribute inspection for the supported SI profile.
- Detection findings with codes, descriptions, severity, and category inside the backend.
- A filtering policy that produces `ALLOW`, `REJECT`, or `REVIEW`.
- FastAPI endpoints for health checks and message processing.
- A React + Vite dashboard for submitting synthetic messages and viewing local analysis history.
- Unit, integration, and property-based tests.

## Processing decisions

| Decision | Meaning |
|---|---|
| `ALLOW` | The message passed the checks currently applied to its supported message path. This is not a guarantee that the message is harmless. |
| `REJECT` | The input or structure failed a required parsing or validation check. |
| `REVIEW` | The structure is unsupported, has findings requiring attention, or needs inspection beyond the current implementation. |

A structurally valid WAP Push message currently returns `REVIEW`. This is intentional: successful WSP/SI structural parsing does not mean the full content has been security-assessed.

## Repository layout

```text
ASOD/
├── backend/
│   ├── api/                 # FastAPI application and endpoints
│   ├── models/              # API request/response models
│   └── services/            # Message-processing orchestration
├── docs/
│   ├── api/                 # API reference
│   ├── architecture/        # Processing architecture
│   ├── deployment/          # Prototype deployment boundaries
│   ├── development/         # Setup and test instructions
│   └── research/            # Threat model and scope
├── frontend/                # React + Vite dashboard
├── integrations/
│   └── simulators/          # Synthetic input simulator
├── security/
│   ├── detection/           # General and WSP detection
│   ├── filtering/           # ALLOW / REJECT / REVIEW policy
│   ├── parsers/             # Message, WSP, WBXML, and SI parsers
│   └── validators/          # Structural validation
└── tests/
    ├── fuzzing/             # Property-based robustness tests
    ├── integration/         # API and pipeline tests
    └── unit/                # Component tests
```

## Requirements

- Python 3.12 recommended.
- Node.js and npm for the frontend.
- A virtual environment for Python dependencies.

## Run locally

### 1. Backend

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.api.main:app --reload
```

The API is available at `http://127.0.0.1:8000`.

Check health:

```bash
curl http://127.0.0.1:8000/health
```

### 2. Frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). The Vite development server proxies `/api` requests to the local FastAPI backend.

## API

- `GET /health` — reports whether the API process is responding.
- `POST /messages/process` — processes one synthetic message.

The request contains `message_type`, `content_base64`, and `declared_length`. Supported message types are `binary_sms` and `wap_push`. The decoded message size is limited by the backend's configured maximum (currently 4096 bytes).

See [API documentation](docs/api/README.md) for request and response examples, validation behavior, and status codes.

## Tests and code quality

From the repository root, with the virtual environment activated:

```bash
ruff check .
python -m pytest
```

Build the frontend:

```bash
cd frontend
npm run build
```

## Data handling

The frontend keeps analysis history in the current browser. It is local to that browser and is not synchronized across devices. The frontend does not save the submitted message content in its history. The backend response contains a decision and textual reasons; structured severity/category values are not currently exposed by the API.

## Security scope and limitations

- Use synthetic test inputs only.
- Do not send test messages to real phones or telecom networks.
- Do not treat `ALLOW` as a safety guarantee.
- WSP/SI parsing is bounded and intentionally conservative; it is not a complete implementation of every WSP, WBXML, or SI feature.
- Some unsupported code pages, charsets, content types, parameters, and WBXML constructs may require review.
- Valid WAP Push messages remain `REVIEW` while deeper security inspection is pending.
- The prototype is not a production telecom gateway, operator filtering system, or substitute for operator security controls.

For more detail, see [the architecture overview](docs/architecture/overview.md), [the threat model](docs/research/threat-model.md), and [the prototype deployment notes](docs/deployment/README.md).
