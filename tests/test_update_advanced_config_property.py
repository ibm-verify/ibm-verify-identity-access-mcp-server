"""Unit tests for the update_advanced_config_property wrapper."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac

PROPERTY_ID = "10405"
PROPERTY_KEY = "otp.totp.max.window"


def _adv_cfg(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.advanced_config


def _update_property(factory: MagicMock) -> MagicMock:
    return _adv_cfg(factory).update_property


def _response(payload: Any, success: bool = True) -> MagicMock:
    return MagicMock(success=success, json=payload)


def _property_factory(properties: list[dict[str, Any]], success: bool = True) -> MagicMock:
    factory = MagicMock()
    _adv_cfg(factory).list_properties.return_value = _response(properties, success)
    return factory


def _default_property(**overrides: Any) -> dict[str, Any]:
    prop: dict[str, Any] = {
        "id": "10405",
        "key": PROPERTY_KEY,
        "value": "20",
        "sensitive": True,
        "category": "otp.totp",
        "datatype": "Integer",
        "readOnly": False,
        "validValues": [],
    }
    prop.update(overrides)
    return prop


def test_update_advanced_config_property_preserves_sensitive_when_true() -> None:
    """When sensitive is omitted/None, the current sensitive=True setting is preserved."""
    factory = _property_factory([_default_property(sensitive=True)])

    aac._update_advanced_config_property(factory, property_id=PROPERTY_ID, value="25")

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="25", sensitive=True)


def test_update_advanced_config_property_preserves_sensitive_when_false() -> None:
    """When sensitive is omitted/None, the current sensitive=False setting is preserved."""
    factory = _property_factory([_default_property(sensitive=False)])

    aac._update_advanced_config_property(factory, property_id=PROPERTY_ID, value="25")

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="25", sensitive=False)


@pytest.mark.parametrize(
    ("existing_sensitive", "explicit_sensitive", "expected"),
    [
        (True, False, False),
        (False, True, True),
        (True, True, True),
        (False, False, False),
    ],
)
def test_update_advanced_config_property_explicit_sensitive_overrides(
    existing_sensitive: bool, explicit_sensitive: bool, expected: bool
) -> None:
    """Explicitly passing sensitive=True or sensitive=False overrides current setting."""
    factory = _property_factory([_default_property(sensitive=existing_sensitive)])

    aac._update_advanced_config_property(
        factory, property_id=PROPERTY_ID, value="25", sensitive=explicit_sensitive
    )

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="25", sensitive=expected)


def test_update_advanced_config_property_preserves_value_when_omitted() -> None:
    """When value is omitted/None, the existing value is preserved."""
    factory = _property_factory([_default_property(value="20", sensitive=True)])

    aac._update_advanced_config_property(factory, property_id=PROPERTY_ID, sensitive=False)

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="20", sensitive=False)


def test_update_advanced_config_property_matches_by_key() -> None:
    """A property key is resolved to its numeric ID, which is what the PUT URL must contain."""
    factory = _property_factory([_default_property(sensitive=True)])

    aac._update_advanced_config_property(factory, property_id=PROPERTY_KEY, value="30")

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="30", sensitive=True)


def test_update_advanced_config_property_integer_listing_id_sent_as_string() -> None:
    """A numeric listing ID is converted to a string for the URL."""
    factory = _property_factory([_default_property(id=10405)])

    aac._update_advanced_config_property(factory, property_id=PROPERTY_KEY, value="30")

    _update_property(factory).assert_called_once_with(PROPERTY_ID, value="30", sensitive=True)


def test_update_advanced_config_property_missing_listing_id_raises() -> None:
    """A matched property without an ID in the listing cannot be addressed in the URL."""
    prop = _default_property()
    del prop["id"]
    factory = _property_factory([prop])

    with pytest.raises(ValueError, match="has no ID"):
        aac._update_advanced_config_property(factory, property_id=PROPERTY_KEY, value="30")

    _update_property(factory).assert_not_called()


def test_update_advanced_config_property_unsafe_listing_id_raises() -> None:
    """An ID from the listing that is unsafe in a URL path is rejected before the PUT."""
    factory = _property_factory([_default_property(id="../x")])

    with pytest.raises(ValueError):
        aac._update_advanced_config_property(factory, property_id=PROPERTY_KEY, value="30")

    _update_property(factory).assert_not_called()


def test_update_advanced_config_property_unknown_id_raises() -> None:
    """ValueError is raised if property_id cannot be found in the listing."""
    factory = _property_factory([_default_property(id=10405)])

    with pytest.raises(ValueError, match="was not found"):
        aac._update_advanced_config_property(factory, property_id="99999", value="25")

    _update_property(factory).assert_not_called()


def test_update_advanced_config_property_listing_failure_returned() -> None:
    """If listing properties fails, the failure response is returned directly."""
    factory = _property_factory([], success=False)

    result = aac._update_advanced_config_property(factory, property_id=PROPERTY_ID, value="25")

    assert result is _adv_cfg(factory).list_properties.return_value
    _update_property(factory).assert_not_called()


def test_update_advanced_config_property_invalid_listing_payload_raises() -> None:
    """If list_properties returns an unexpected payload (not a list), ValueError is raised."""
    factory = MagicMock()
    _adv_cfg(factory).list_properties.return_value = _response(
        {"invalid": "structure"}, success=True
    )

    with pytest.raises(ValueError, match="Unexpected response"):
        aac._update_advanced_config_property(factory, property_id=PROPERTY_ID, value="25")

    _update_property(factory).assert_not_called()
