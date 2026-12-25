from security.parsers.si_vocabulary import (
    SI_ACTION_VALUES,
    lookup_si_attribute_start,
    lookup_si_attribute_value,
    lookup_si_tag,
)


def test_lookup_si_tags():
    assert lookup_si_tag(0x05) == "si"
    assert lookup_si_tag(0x06) == "indication"
    assert lookup_si_tag(0x07) == "info"
    assert lookup_si_tag(0x08) == "item"


def test_lookup_unknown_si_tag():
    assert lookup_si_tag(0x09) is None


def test_lookup_si_attribute_starts():
    assert lookup_si_attribute_start(0x05) == ("action", "signal-none")
    assert lookup_si_attribute_start(0x0D) == ("href", "http://www.")
    assert lookup_si_attribute_start(0x10) == ("si-expires", "")


def test_lookup_item_class_attribute():
    assert lookup_si_attribute_start(0x12) == ("class", "")


def test_lookup_si_attribute_value_tokens():
    assert lookup_si_attribute_value(0x85) == ".com/"
    assert lookup_si_attribute_value(0x88) == ".org/"


def test_unknown_attribute_value_token():
    assert lookup_si_attribute_value(0x89) is None


def test_si_action_values():
    assert "delete" in SI_ACTION_VALUES
    assert "signal-medium" in SI_ACTION_VALUES


def test_si_class_value_prefix_range():
    from security.parsers.si_vocabulary import is_si_class_value_prefix

    assert is_si_class_value_prefix(0xB0)
    assert is_si_class_value_prefix(0xFF)
    assert not is_si_class_value_prefix(0xAF)
    assert not is_si_class_value_prefix(0x85)
    assert not is_si_class_value_prefix(True)
