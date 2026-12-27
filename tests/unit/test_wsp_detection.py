from security.detection.engine import FindingCategory, FindingSeverity
from security.detection.wsp_engine import detect_wsp_message
from security.parsers.wsp_content_type import ParsedWSPContentType
from security.parsers.wsp_header_fields import ParsedWSPHeaderField
from security.parsers.wsp_message import ParsedWSPPushMessage
from security.parsers.wsp_parameters import ParsedWSPParameter


def make_message(
    headers=(), media_type_code=None, media_type_text=None, parameters=(), charset=106
):
    content_type = ParsedWSPContentType(
        media_type_code=media_type_code,
        media_type_text=media_type_text,
        parameters=tuple(parameters),
        is_general_form=False,
        consumed=1,
    )

    return ParsedWSPPushMessage(
        transaction_id=1,
        pdu_type=0x06,
        content_type=content_type,
        additional_headers=b"",
        parsed_headers=tuple(headers),
        body=(
            bytes([0x03, 0x05, charset, 0x00, 0x45, 0x06, 0x01])
            if media_type_code == 0x2E
            or (
                media_type_text is not None
                and media_type_text.lower() == "application/vnd.wap.sic"
            )
            else bytes.fromhex("03 05 6a 00 05")
        ),
    )


def test_default_code_page_has_no_findings():
    header = ParsedWSPHeaderField(
        field_code=0x01,
        code_page=1,
        name=None,
        raw_value=b"\x01",
    )

    assert detect_wsp_message(make_message([header])) == []


def test_uninspected_code_page_requires_review():
    header = ParsedWSPHeaderField(
        field_code=0x01,
        code_page=2,
        name=None,
        raw_value=b"\x01",
    )

    findings = detect_wsp_message(make_message([header]))

    assert len(findings) == 1
    assert findings[0].code == "UNINSPECTED_HEADER_CODE_PAGE"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].category == FindingCategory.PROTOCOL


def test_message_without_additional_headers_has_no_findings():
    assert detect_wsp_message(make_message()) == []


def test_multiple_uninspected_headers_create_one_finding():
    headers = [
        ParsedWSPHeaderField(
            field_code=0x01,
            code_page=2,
            name=None,
            raw_value=b"\x01",
        ),
        ParsedWSPHeaderField(
            field_code=0x02,
            code_page=3,
            name=None,
            raw_value=b"\x02",
        ),
    ]

    findings = detect_wsp_message(make_message(headers))

    assert len(findings) == 1
    assert findings[0].code == "UNINSPECTED_HEADER_CODE_PAGE"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].category == FindingCategory.PROTOCOL


def test_reserved_default_header_code_requires_review():
    header = ParsedWSPHeaderField(
        field_code=0x48,
        code_page=1,
        name=None,
        raw_value=b"\x01",
    )

    findings = detect_wsp_message(make_message([header]))

    assert len(findings) == 1
    assert findings[0].code == "RESERVED_DEFAULT_HEADER_CODE"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].category == FindingCategory.PROTOCOL


def test_assigned_default_header_code_is_not_flagged():
    header = ParsedWSPHeaderField(
        field_code=0x50,
        code_page=1,
        name=None,
        raw_value=b"\x01",
    )

    assert detect_wsp_message(make_message([header])) == []


def test_unknown_numeric_media_type_requires_review():
    findings = detect_wsp_message(make_message(media_type_code=0x7F))

    assert len(findings) == 1
    assert findings[0].code == "UNRECOGNIZED_NUMERIC_MEDIA_TYPE"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].category == FindingCategory.CONTENT


def test_registered_numeric_media_type_inspects_si_document():
    findings = detect_wsp_message(make_message(media_type_code=0x2E))

    assert findings == []


def test_malformed_wbxml_header_requires_review():
    message = make_message(media_type_code=0x2E)
    message = ParsedWSPPushMessage(
        transaction_id=message.transaction_id,
        pdu_type=message.pdu_type,
        content_type=message.content_type,
        additional_headers=message.additional_headers,
        parsed_headers=message.parsed_headers,
        body=bytes.fromhex("03 05 6a 03 58"),
    )

    findings = detect_wsp_message(message)

    assert any(
        finding.code == "INVALID_WBXML_HEADER"
        and finding.severity == FindingSeverity.MEDIUM
        and finding.category == FindingCategory.CONTENT
        for finding in findings
    )


def test_malformed_si_document_requires_review():
    message = make_message(media_type_code=0x2E)
    message = ParsedWSPPushMessage(
        transaction_id=message.transaction_id,
        pdu_type=message.pdu_type,
        content_type=message.content_type,
        additional_headers=message.additional_headers,
        parsed_headers=message.parsed_headers,
        body=bytes.fromhex("03 05 6a 00 45 01"),
    )

    findings = detect_wsp_message(message)

    assert any(
        finding.code == "INVALID_SI_DOCUMENT"
        and finding.severity == FindingSeverity.MEDIUM
        and finding.category == FindingCategory.CONTENT
        for finding in findings
    )


def test_registered_textual_si_media_type_inspects_si_document():
    findings = detect_wsp_message(
        make_message(media_type_text="Application/Vnd.Wap.Sic")
    )

    assert findings == []


def test_uninspected_textual_media_type_requires_review():
    findings = detect_wsp_message(
        make_message(media_type_text="application/vnd.example.unknown")
    )

    assert len(findings) == 1
    assert findings[0].code == "UNINSPECTED_TEXT_MEDIA_TYPE"
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert findings[0].category == FindingCategory.CONTENT


def test_content_type_parameter_requires_review():
    parameter = ParsedWSPParameter(
        token=1,
        name=None,
        value=1,
        value_kind="integer",
        raw_value=b"\\x81",
        is_typed=True,
        consumed=2,
    )

    findings = detect_wsp_message(
        make_message(media_type_code=0x2E, parameters=[parameter])
    )

    assert any(
        finding.code == "UNINSPECTED_CONTENT_TYPE_PARAMETER"
        and finding.severity == FindingSeverity.MEDIUM
        and finding.category == FindingCategory.CONTENT
        for finding in findings
    )


def test_uninspected_wbxml_charset_requires_review():
    findings = detect_wsp_message(make_message(media_type_code=0x2E, charset=4))

    assert any(
        finding.code == "UNINSPECTED_WBXML_CHARSET"
        and finding.severity == FindingSeverity.MEDIUM
        and finding.category == FindingCategory.CONTENT
        for finding in findings
    )
