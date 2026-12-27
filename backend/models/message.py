from pydantic import BaseModel, ConfigDict, Field

from security.parsers.message import MAX_MESSAGE_SIZE

MAX_BASE64_LENGTH = 4 * ((MAX_MESSAGE_SIZE + 2) // 3)


class MessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message_type: str = Field(strict=True)
    content_base64: str = Field(strict=True, max_length=MAX_BASE64_LENGTH)
    declared_length: int = Field(strict=True, ge=0)


class MessageResponse(BaseModel):
    decision: str
    reasons: list[str]
