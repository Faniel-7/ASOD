from dataclasses import dataclass

MAX_MESSAGE_SIZE = 4096

SUPPORTED_MESSAGE_TYPES = {
    "binary_sms",
    "wap_push",
}


@dataclass(frozen=True)
class SyntheticMessage:
    message_type: str
    content: bytes
    declared_length: int
