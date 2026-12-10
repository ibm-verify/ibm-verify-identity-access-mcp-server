"""Unit tests for the update_advanced_config_property wrapper."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac


def _update_property(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.advanced_config.update_property


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, False),
        ({"sensitive": None}, False),
        ({"sensitive": False}, False),
        ({"sensitive": True}, True),
    ],
)
def test_sensitive_is_always_a_boolean(kwargs: dict[str, bool | None], expected: bool) -> None:
    """The appliance rejects a PUT without "sensitive", so the wrapper must always send it."""
    factory = MagicMock()

    aac._update_advanced_config_property(factory, property_id="10405", value="25", **kwargs)

    _update_property(factory).assert_called_once_with("10405", value="25", sensitive=expected)
