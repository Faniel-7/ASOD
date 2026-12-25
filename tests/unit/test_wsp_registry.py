from security.parsers.wsp_registry import (
    DEFAULT_HEADER_NAMES,
    is_reserved_default_header_code,
    lookup_wsp_header_name,
)


def test_default_header_registry_contains_expected_assignments():
    assert len(DEFAULT_HEADER_NAMES) == 73
    assert DEFAULT_HEADER_NAMES[0x2F] == "X-Wap-Application-Id"
    assert DEFAULT_HEADER_NAMES[0x30] == "X-Wap-Content-URI"
    assert DEFAULT_HEADER_NAMES[0x50] == "X-Oma-GwMO"


def test_lookup_known_default_header():
    assert lookup_wsp_header_name(0x2F, 1) == "X-Wap-Application-Id"


def test_lookup_unknown_header_returns_none():
    assert lookup_wsp_header_name(0x48, 1) is None


def test_lookup_non_default_code_page_returns_none():
    assert lookup_wsp_header_name(0x2F, 2) is None


def test_lookup_missing_code_returns_none():
    assert lookup_wsp_header_name(None, 1) is None


def test_reserved_default_header_code_is_detected():
    assert is_reserved_default_header_code(0x48, 1)
    assert is_reserved_default_header_code(0x7F, 1)


def test_assigned_default_header_code_is_not_reserved():
    assert not is_reserved_default_header_code(0x2F, 1)
    assert not is_reserved_default_header_code(0x50, 1)


def test_non_default_code_page_is_not_classified_as_default_reserved():
    assert not is_reserved_default_header_code(0x48, 2)
