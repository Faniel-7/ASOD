"""WAP Service Indication (SI) WBXML vocabulary."""

SI_TAGS = {
    0x05: "si",
    0x06: "indication",
    0x07: "info",
    0x08: "item",
}

SI_ATTRIBUTE_STARTS = {
    0x05: ("action", "signal-none"),
    0x06: ("action", "signal-low"),
    0x07: ("action", "signal-medium"),
    0x08: ("action", "signal-high"),
    0x09: ("action", "delete"),
    0x0A: ("created", ""),
    0x0B: ("href", ""),
    0x0C: ("href", "http://"),
    0x0D: ("href", "http://www."),
    0x0E: ("href", "https://"),
    0x0F: ("href", "https://www."),
    0x10: ("si-expires", ""),
    0x11: ("si-id", ""),
    0x12: ("class", ""),
}

SI_ATTRIBUTE_VALUE_TOKENS = {
    0x85: ".com/",
    0x86: ".edu/",
    0x87: ".net/",
    0x88: ".org/",
}

SI_ACTION_VALUES = frozenset(
    {
        "signal-none",
        "signal-low",
        "signal-medium",
        "signal-high",
        "delete",
    }
)


def lookup_si_tag(token: int) -> str | None:
    if isinstance(token, bool) or not isinstance(token, int):
        return None
    return SI_TAGS.get(token)


def lookup_si_attribute_start(token: int) -> tuple[str, str] | None:
    if isinstance(token, bool) or not isinstance(token, int):
        return None
    return SI_ATTRIBUTE_STARTS.get(token)


def lookup_si_attribute_value(token: int) -> str | None:
    if isinstance(token, bool) or not isinstance(token, int):
        return None
    return SI_ATTRIBUTE_VALUE_TOKENS.get(token)


def is_si_class_value_prefix(token: int) -> bool:
    """Check whether a token belongs to the registered SI class-prefix range."""
    return (
        isinstance(token, int) and not isinstance(token, bool) and 0xB0 <= token <= 0xFF
    )
