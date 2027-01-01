# Deployment Notes

## Current deployment status

ASOD is a local development prototype. It is not approved or designed for production telecom deployment.

The supported demonstration runs two local processes:

1. FastAPI backend.
2. React + Vite development frontend.

The frontend development server proxies API requests to the local backend.

## Local run

Backend:

```bash
source .venv/bin/activate
uvicorn backend.api.main:app --reload
```

Frontend, in another terminal:

```bash
cd frontend
npm install
npm run dev
```

Use the local frontend URL printed by Vite. The backend health endpoint is `/health`.

## Production deployment is not covered

The repository does not currently provide a production deployment configuration. Before any operator-facing deployment, the project would need, at minimum:

- Written authorization and an agreed integration scope from the network operator.
- An operator-specific integration design and approved gateway interface.
- Authentication, authorization, transport security, secrets management, and audit controls.
- Load, latency, availability, and resource-exhaustion testing.
- False-positive measurement using authorized representative traffic.
- Shadow-mode evaluation before any enforcement.
- Monitoring, incident response, rollback, and high-availability plans.
- Privacy review and documented data retention rules.

Do not connect this prototype to live telecom traffic or use it to block subscriber messages.

## Operational caveats

- `/health` reports API process responsiveness only.
- Browser history is local to the browser and is not a centralized audit log.
- Message content is not stored in the frontend history.
- The API returns decision strings and textual reasons; it does not currently expose structured severity/category values.
- `ALLOW` is not a guarantee of safety.
- Structurally valid WAP Push messages remain `REVIEW` while deeper security inspection is pending.
