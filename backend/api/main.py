import base64
import binascii

from fastapi import FastAPI, HTTPException

from backend.models.message import MessageRequest, MessageResponse
from backend.services.message_processor import process_message
from security.parsers.message import SyntheticMessage

app = FastAPI(
    title="ASOD API",
    description="Synthetic message security processing service.",
    version="1.0.0",
)


@app.get("/health")
def health_check():
    return {"status": "healthy", "service": "ASOD"}


@app.post("/messages/process", response_model=MessageResponse)
def process_message_endpoint(request: MessageRequest):
    try:
        content = base64.b64decode(
            request.content_base64,
            validate=True,
        )
    except (binascii.Error, ValueError):
        raise HTTPException(
            status_code=400,
            detail="Invalid Base64 content.",
        )

    message = SyntheticMessage(
        message_type=request.message_type,
        content=content,
        declared_length=request.declared_length,
    )

    result = process_message(message)

    return MessageResponse(
        decision=result.decision.value,
        reasons=list(result.reasons),
    )
