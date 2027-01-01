# ASOD API Reference

## Base URL

For local development, the FastAPI service normally listens at:

```text
http://127.0.0.1:8000
```

Interactive OpenAPI documentation is available from FastAPI at `/docs` while the service is running.

## `GET /health`

Returns the process health status.

Example:

```bash
curl http://127.0.0.1:8000/health
```

Example response:

```json
{
  "status": "healthy",
  "service": "ASOD"
}
```

This endpoint confirms that the API process responds. It does not verify telecom network health or prove that the service is production-ready.

## `POST /messages/process`

Processes one synthetic message.

### Request fields

| Field | Type | Description |
|---|---|---|
| `message_type` | string | Supported values: `binary_sms` or `wap_push`. |
| `content_base64` | string | Message bytes encoded as Base64. |
| `declared_length` | integer | Declared decoded message length in bytes; must be non-negative. |

Unexpected request fields are rejected. Field types are strict; values are not silently coerced.

### Example request shape

```json
{
  "message_type": "binary_sms",
  "content_base64": "BASE64_ENCODED_SYNTHETIC_BYTES",
  "declared_length": 10
}
```

Replace the Base64 placeholder with the Base64 encoding of your own benign synthetic test bytes. `declared_length` must equal the number of decoded bytes.

### Example response shape

```json
{
  "decision": "ALLOW",
  "reasons": [
    "Message passed validation and detection."
  ]
}
```

The actual decision and reasons depend on the submitted input. Possible decisions are `ALLOW`, `REJECT`, and `REVIEW`.

### Decision behavior

- `ALLOW`: current checks passed for the supported processing path.
- `REJECT`: parsing or required validation failed.
- `REVIEW`: unsupported or incompletely inspected content, or findings requiring attention.

A structurally valid WAP Push message currently returns `REVIEW` because deeper security inspection is pending.

### Input limits and errors

- The decoded message size is bounded by the backend's `MAX_MESSAGE_SIZE` setting (currently 4096 bytes).
- Invalid Base64 content returns HTTP `400`.
- Request schema/type/constraint failures return HTTP `422`.
- A valid request can still produce a `REJECT` decision in the response body when the message itself is malformed or unsupported.

### Response fields

| Field | Type | Description |
|---|---|---|
| `decision` | string | `ALLOW`, `REJECT`, or `REVIEW`. |
| `reasons` | array of strings | Human-readable explanations returned by the processing pipeline. |

The current public API does not expose structured finding severity or category fields. The frontend must not infer or fabricate those values.

## Development proxy

The Vite development server proxies frontend `/api` requests to the local FastAPI service. See `frontend/vite.config.js` and `frontend/README.md` for the frontend workflow.
