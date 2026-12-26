from dataclasses import dataclass

from security.parsers.wsp_headers import (
    ParsedContentType,
    WSPHeaderParseError,
    parse_content_type,
)
from security.parsers.wsp_parameters import (
    ParsedWSPParameter,
    WSPParameterParseError,
    parse_wsp_parameters,
)


class WSPContentTypeParseError(ValueError):
    """Raised when a complete WSP Content-Type cannot be parsed."""


@dataclass(frozen=True)
class ParsedWSPContentType:
    media_type_code: int | None
    media_type_text: str | None
    parameters: tuple[ParsedWSPParameter, ...]
    is_general_form: bool
    consumed: int


def parse_wsp_content_type(
    data: bytes,
    offset: int = 0,
) -> ParsedWSPContentType:
    """Parse a Content-Type value and all its parameters."""

    try:
        parsed: ParsedContentType = parse_content_type(data, offset)

        parameters = parse_wsp_parameters(parsed.parameters)

    except (WSPHeaderParseError, WSPParameterParseError) as error:
        raise WSPContentTypeParseError(str(error)) from error

    return ParsedWSPContentType(
        media_type_code=parsed.media_type_code,
        media_type_text=parsed.media_type_text,
        parameters=parameters,
        is_general_form=parsed.is_general_form,
        consumed=parsed.consumed,
    )
