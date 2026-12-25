"""Conservative lookup helpers for WSP media types."""

WSP_MEDIA_TYPES: dict[int, str] = {
    0x2E: "application/vnd.wap.sic",
}


def lookup_wsp_media_type(code: int) -> str | None:
    """Return the registered name for a numeric WSP media-type code."""
    if isinstance(code, bool) or not isinstance(code, int):
        return None

    return WSP_MEDIA_TYPES.get(code)


def normalize_text_media_type(value: str | None) -> str | None:
    """Normalize a textual media type without changing its structure."""
    if value is None:
        return None

    return value.lower()
