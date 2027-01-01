# Development Guide

## Prerequisites

- Python 3.12 recommended.
- Node.js and npm.
- Git.
- A terminal on a supported development system.

## Backend setup

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run the API:

```bash
uvicorn backend.api.main:app --reload
```

The local API normally listens on `http://127.0.0.1:8000`.

## Frontend setup

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Vite prints the local frontend URL. Its development proxy forwards `/api` requests to the FastAPI backend. Keep the backend running while using the dashboard.

Build the frontend:

```bash
npm run build
```

## Automated checks

From the repository root, activate the virtual environment and run:

```bash
ruff check .
python -m pytest
```

Run the frontend production build separately:

```bash
cd frontend
npm run build
```

## Test organization

- `tests/unit/`: parser, validator, detection, filtering, and protocol component tests.
- `tests/integration/`: API and end-to-end processing pipeline tests.
- `tests/fuzzing/`: property-based tests for robustness against varied synthetic inputs.

Use synthetic data only. Do not transmit test messages to real devices or networks.

## Development conventions

- Inspect the current implementation before changing protocol behavior.
- Keep parser bounds and resource limits explicit.
- Keep parsing, validation, detection, and policy responsibilities separate.
- Add focused regression tests for bug fixes.
- Run Ruff and the complete pytest suite after backend changes.
- Run `npm run build` after frontend changes.
- Avoid committing virtual environments, `node_modules`, build output, caches, or temporary backup files.
