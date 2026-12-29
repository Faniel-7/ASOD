from security.parsers.wsp_media_types import (
    lookup_wsp_media_type,
    normalize_text_media_type,
)


def test_lookup_registered_wsp_media_type():
    assert lookup_wsp_media_type(0x2E) == "application/vnd.wap.sic"


def test_unknown_numeric_media_type_is_preserved_as_unknown():
    assert lookup_wsp_media_type(0x7F) is None


def test_invalid_numeric_code_returns_unknown():
    assert lookup_wsp_media_type(True) is None
    assert lookup_wsp_media_type("46") is None


def test_normalize_text_media_type():
    assert (
        normalize_text_media_type("Application/Vnd.Test")
        == "application/vnd.test"
    )


def test_none_text_media_type_remains_none():
    assert normalize_text_media_type(None) is None
