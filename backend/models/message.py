from pydantic import BaseModel, Field

from security.parsers.message import MAX_MESSAGE_SIZE

MAX_BASE64_LENGTH = 4 * ((MAX_MESSAGE_SIZE + 2) // 3)


class MessageRequest(BaseModel):
    message_type: str
    content_base64: str = Field(max_length=MAX_BASE64_LENGTH)
    declared_length: int = Field(ge=0)


class MessageResponse(BaseModel):
    decision: str
    reasons: list[str]
