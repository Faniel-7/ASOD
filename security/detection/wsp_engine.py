from security.detection.engine import (
    DetectionFinding,
    FindingCategory,
    FindingSeverity,
)
from security.parsers.si_parser import SIParseError, parse_si_document
from security.parsers.wbxml import WBXMLParseError, parse_wbxml_header
from security.parsers.wsp_header_fields import DEFAULT_HEADER_CODE_PAGE
from security.parsers.wsp_media_types import (
    lookup_wsp_media_type,
    normalize_text_media_type,
)
from security.parsers.wsp_message import ParsedWSPPushMessage
from security.parsers.wsp_registry import is_reserved_default_header_code


def detect_wsp_message(
    message: ParsedWSPPushMessage,
) -> list[DetectionFinding]:
    """Identify WSP structures that ASOD cannot fully inspect yet."""

    findings = []

    media_type_code = message.content_type.media_type_code
    media_type_text = normalize_text_media_type(message.content_type.media_type_text)

    media_type = (
        lookup_wsp_media_type(media_type_code)
        if media_type_code is not None
        else media_type_text
    )

    if media_type_code is not None and media_type is None:
        findings.append(
            DetectionFinding(
                code="UNRECOGNIZED_NUMERIC_MEDIA_TYPE",
                description=(
                    "WSP Content-Type uses a numeric media type "
                    "that ASOD does not currently recognize."
                ),
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.CONTENT,
            )
        )
    elif media_type_text is not None and media_type_text != "application/vnd.wap.sic":
        findings.append(
            DetectionFinding(
                code="UNINSPECTED_TEXT_MEDIA_TYPE",
                description=(
                    "WSP Content-Type uses a textual media type "
                    "for which ASOD has no inspection profile."
                ),
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.CONTENT,
            )
        )

    if message.content_type.parameters:
        findings.append(
            DetectionFinding(
                code="UNINSPECTED_CONTENT_TYPE_PARAMETER",
                description=(
                    "WSP Content-Type contains parameters whose "
                    "semantics ASOD does not currently inspect."
                ),
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.CONTENT,
            )
        )

    if media_type == "application/vnd.wap.sic":
        try:
            wbxml_header = parse_wbxml_header(message.body)

            if wbxml_header.charset != 106:
                findings.append(
                    DetectionFinding(
                        code="UNINSPECTED_WBXML_CHARSET",
                        description=(
                            f"WBXML uses charset {wbxml_header.charset}, "
                            "which ASOD does not currently inspect."
                        ),
                        severity=FindingSeverity.MEDIUM,
                        category=FindingCategory.CONTENT,
                    )
                )
        except WBXMLParseError as error:
            findings.append(
                DetectionFinding(
                    code="INVALID_WBXML_HEADER",
                    description=f"WSP SI body has an invalid WBXML header: {error}",
                    severity=FindingSeverity.MEDIUM,
                    category=FindingCategory.CONTENT,
                )
            )
        else:
            try:
                parse_si_document(wbxml_header)
            except SIParseError as error:
                findings.append(
                    DetectionFinding(
                        code="INVALID_SI_DOCUMENT",
                        description=f"WSP SI body has an invalid SI document: {error}",
                        severity=FindingSeverity.MEDIUM,
                        category=FindingCategory.CONTENT,
                    )
                )

    has_uninspected_code_page = any(
        header.code_page is not None and header.code_page != DEFAULT_HEADER_CODE_PAGE
        for header in message.parsed_headers
    )

    has_reserved_header_code = any(
        is_reserved_default_header_code(
            header.field_code,
            header.code_page,
        )
        for header in message.parsed_headers
    )

    if has_uninspected_code_page:
        findings.append(
            DetectionFinding(
                code="UNINSPECTED_HEADER_CODE_PAGE",
                description=(
                    "WSP header uses a code page whose field "
                    "semantics are not yet inspected."
                ),
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.PROTOCOL,
            )
        )

    if has_reserved_header_code:
        findings.append(
            DetectionFinding(
                code="RESERVED_DEFAULT_HEADER_CODE",
                description=(
                    "WSP header uses a numeric field code reserved "
                    "in the default header code page."
                ),
                severity=FindingSeverity.MEDIUM,
                category=FindingCategory.PROTOCOL,
            )
        )

    return findings
