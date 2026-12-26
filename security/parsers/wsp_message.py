from dataclasses import dataclass

from security.parsers.wsp import (
    WSPParseError,
    parse_wsp_push_pdu,
)
from security.parsers.wsp_content_type import (
    ParsedWSPContentType,
    WSPContentTypeParseError,
    parse_wsp_content_type,
)
from security.parsers.wsp_header_fields import (
    ParsedWSPHeaderField,
    WSPHeaderFieldsParseError,
    parse_wsp_header_fields,
)
from security.parsers.wsp_header_semantics import (
    WSPHeaderSemanticParseError,
    validate_wsp_header_semantics,
)


class WSPMessageParseError(ValueError):
    """Raised when a complete WSP Push message is invalid."""


@dataclass(frozen=True)
class ParsedWSPPushMessage:
    transaction_id: int
    pdu_type: int
    content_type: ParsedWSPContentType
    additional_headers: bytes
    parsed_headers: tuple[ParsedWSPHeaderField, ...]
    body: bytes


def parse_wsp_push_message(data: bytes) -> ParsedWSPPushMessage:
    """Parse WSP Push framing, Content-Type, and additional headers."""

    try:
        pdu = parse_wsp_push_pdu(data)

        content_type = parse_wsp_content_type(pdu.header)

        additional_headers = pdu.header[content_type.consumed:]

        parsed_headers = parse_wsp_header_fields(additional_headers)

        for header in parsed_headers:
            validate_wsp_header_semantics(
                header,
                body_length=len(pdu.body),
            )

    except (
        WSPParseError,
        WSPContentTypeParseError,
        WSPHeaderFieldsParseError,
        WSPHeaderSemanticParseError,
    ) as error:
        raise WSPMessageParseError(str(error)) from error

    return ParsedWSPPushMessage(
        transaction_id=pdu.transaction_id,
        pdu_type=pdu.pdu_type,
        content_type=content_type,
        additional_headers=additional_headers,
        parsed_headers=parsed_headers,
        body=pdu.body,
    )
