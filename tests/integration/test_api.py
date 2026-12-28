import base64

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.models.message import MAX_BASE64_LENGTH

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_valid_message_is_allowed():
    content = base64.b64encode(b"Hello ASOD").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "binary_sms",
            "content_base64": content,
            "declared_length": 10,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


def test_inconsistent_length_is_rejected():
    content = base64.b64encode(b"Hello").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "binary_sms",
            "content_base64": content,
            "declared_length": 20,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REJECT"


def test_invalid_base64_returns_bad_request():
    response = client.post(
        "/messages/process",
        json={
            "message_type": "binary_sms",
            "content_base64": "%%%",
            "declared_length": 3,
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid Base64 content."


def test_unsupported_message_type_is_rejected():
    content = base64.b64encode(b"example").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "unsupported",
            "content_base64": content,
            "declared_length": 7,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REJECT"


def test_oversized_base64_content_is_rejected():
    response = client.post(
        "/messages/process",
        json={
            "message_type": "binary_sms",
            "content_base64": "A" * (MAX_BASE64_LENGTH + 1),
            "declared_length": 10,
        },
    )

    assert response.status_code == 422


def test_valid_wap_push_requires_security_review():
    payload = bytes.fromhex("01 06 01 ae 03 05 6a 00 45 c6 01 01 01")
    content = base64.b64encode(payload).decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": len(payload),
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REVIEW"
    assert any(
        "security inspection is pending" in reason
        for reason in response.json()["reasons"]
    )


def test_malformed_wap_push_is_rejected():
    content = base64.b64encode(b"\x01\x06\x05\xae").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": 4,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REJECT"
    assert "Invalid WSP Push structure" in response.json()["reasons"][0]


def test_uninspected_wsp_code_page_requires_review():
    content = base64.b64encode(b"\x01\x06\x04\xae\x02\x80\x81").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": 7,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REVIEW"
    assert any("code page" in reason for reason in response.json()["reasons"])


def test_reserved_wsp_header_code_requires_review():
    content = base64.b64encode(b"\x01\x06\x03\xae\xc8\x81").decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": 6,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REVIEW"
    assert any("reserved" in reason for reason in response.json()["reasons"])


def test_near_limit_wap_push_also_gets_general_detection():
    payload = b"\x01\x06\x01\xae" + (b"A" * 3700)
    content = base64.b64encode(payload).decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": len(payload),
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "REVIEW"
    assert any(
        "close to the maximum" in reason for reason in response.json()["reasons"]
    )
    assert any(
        "security inspection is pending" in reason
        for reason in response.json()["reasons"]
    )


def test_combined_general_and_wsp_findings_are_preserved():
    payload = b"\x01\x06\x04\xae\x02\x80\x81" + (b"A" * 3700)
    content = base64.b64encode(payload).decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": len(payload),
        },
    )

    assert response.status_code == 200
    result = response.json()

    assert result["decision"] == "REVIEW"
    assert any(
        "[NEAR_SIZE_LIMIT] MEDIUM/RESOURCE:" in reason for reason in result["reasons"]
    )
    assert any(
        "[UNINSPECTED_HEADER_CODE_PAGE] MEDIUM/PROTOCOL:" in reason
        for reason in result["reasons"]
    )
    assert any(
        "security inspection is pending" in reason for reason in result["reasons"]
    )


def test_unrecognized_numeric_media_type_requires_review():
    payload = b"\x01\x06\x01\xff\x00"
    content = base64.b64encode(payload).decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": len(payload),
        },
    )

    assert response.status_code == 200
    result = response.json()

    assert result["decision"] == "REVIEW"
    assert any(
        "[UNRECOGNIZED_NUMERIC_MEDIA_TYPE] MEDIUM/CONTENT:" in reason
        for reason in result["reasons"]
    )


def test_malformed_si_document_requires_review():
    payload = bytes.fromhex("01 06 01 ae 03 05 6a 00 45 01")
    content = base64.b64encode(payload).decode()

    response = client.post(
        "/messages/process",
        json={
            "message_type": "wap_push",
            "content_base64": content,
            "declared_length": len(payload),
        },
    )

    assert response.status_code == 200
    result = response.json()

    assert result["decision"] == "REVIEW"
    assert any(
        "[INVALID_SI_DOCUMENT] MEDIUM/CONTENT:" in reason
        for reason in result["reasons"]
    )
    assert any(
        "security inspection is pending" in reason for reason in result["reasons"]
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("message_type", 123),
        ("content_base64", 123),
        ("declared_length", "10"),
        ("declared_length", True),
    ],
)
def test_request_rejects_coerced_field_types(field, value):
    request_data = {
        "message_type": "binary_sms",
        "content_base64": base64.b64encode(b"Hello").decode(),
        "declared_length": 5,
    }
    request_data[field] = value

    response = client.post("/messages/process", json=request_data)

    assert response.status_code == 422


def test_request_rejects_unexpected_fields():
    response = client.post(
        "/messages/process",
        json={
            "message_type": "binary_sms",
            "content_base64": base64.b64encode(b"Hello").decode(),
            "declared_length": 5,
            "unexpected": "ignored?",
        },
    )

    assert response.status_code == 422
