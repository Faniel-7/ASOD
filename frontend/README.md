# ASOD Frontend

React + Vite frontend based on the supplied ASOD Team A design references.

## Setup

```bash
npm install
cp .env.example .env
npm run dev
```

The Vite development server proxies `/api` to `http://localhost:8000` by default. Start the FastAPI backend separately:

```bash
cd ..
source .venv/bin/activate
uvicorn backend.api.main:app --reload
```

## Configuration

- `VITE_API_BASE_URL=/api` uses the Vite development proxy.
- `VITE_MESSAGE_TYPES=` optionally provides a comma-separated list of message types accepted by the backend. If empty, the message type field remains editable.

## Notes

- Analysis history is stored locally in the current browser. It is not server-side or cross-device history.
- The overview charts use actual locally recorded analysis results.
- Finding severity and category charts are intentionally not fabricated because the current API response does not provide structured severity/category fields.
- Mobile navigation is fixed to the bottom of the viewport and respects device safe-area insets.
