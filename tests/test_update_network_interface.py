"""Unit tests for the read-modify-write behaviour of _update_network_interface."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry.system import (
    _update_network_interface,
)
from ibm_verify_identity_access_mcp_server.tools.utils import keep_existing_value

UUID = "iface-1"


def _interface(**overrides: Any) -> dict[str, Any]:
    iface: dict[str, Any] = {
        "uuid": UUID,
        "name": "mgmt",
        "comment": "old",
        "enabled": True,
        "vlanId": None,
        "bondingMode": "none",
        "ipv4": {
            "dhcp": {"enabled": False, "allowManagement": False, "providesDefaultRoute": False},
            "addresses": [
                {
                    "address": "10.0.0.5",
                    "maskOrPrefix": "24",
                    "broadcastAddress": "10.0.0.255",
                    "allowManagement": True,
                    "enabled": True,
                }
            ],
            "overrideSubnetChecking": False,
        },
        "ipv6": {"dhcp": {"enabled": False, "allowManagement": False}, "addresses": []},
    }
    iface.update(overrides)
    return iface


def _factory(interfaces: list[dict[str, Any]], success: bool = True) -> MagicMock:
    factory = MagicMock()
    ifaces = factory.get_system_settings.return_value.interfaces
    ifaces.list_interfaces.return_value = MagicMock(
        success=success, json={"interfaces": interfaces}
    )
    return factory


def _update_mock(factory: MagicMock) -> MagicMock:
    return factory.get_system_settings.return_value.interfaces.update_interface


def test_keep_existing_value() -> None:
    assert keep_existing_value(None, "x") == "x"
    assert keep_existing_value(False, True) is False
    assert keep_existing_value("", "x") == ""


def test_only_comment_preserves_everything_else() -> None:
    factory = _factory([_interface()])

    _update_network_interface(factory, interface_uuid=UUID, comment="new")

    kwargs = _update_mock(factory).call_args.kwargs
    assert _update_mock(factory).call_args.args == (UUID,)
    assert kwargs["comment"] == "new"
    assert kwargs["name"] == "mgmt"
    assert kwargs["enabled"] is True
    assert kwargs["ipv4_address"] == "10.0.0.5"
    assert kwargs["ipv4_mask_or_prefix"] == "24"
    assert kwargs["ipv4_broadcast_address"] == "10.0.0.255"
    assert kwargs["ipv4_allow_management"] is True
    assert kwargs["ipv4_dhcp_enabled"] is False
    assert kwargs["ipv6_enabled"] is None
    assert kwargs["ipv6_dhcp_enabled"] is False


def test_explicit_false_overrides_existing() -> None:
    factory = _factory([_interface()])

    _update_network_interface(factory, interface_uuid=UUID, ipv4_allow_management=False)

    assert _update_mock(factory).call_args.kwargs["ipv4_allow_management"] is False


def test_unknown_interface_raises() -> None:
    factory = _factory([_interface()])

    with pytest.raises(ValueError, match="not found"):
        _update_network_interface(factory, interface_uuid="missing", comment="x")

    _update_mock(factory).assert_not_called()


def test_multiple_addresses_rejected() -> None:
    iface = _interface()
    iface["ipv4"]["addresses"].append({"address": "10.0.0.6", "maskOrPrefix": "24"})
    factory = _factory([iface])

    with pytest.raises(ValueError, match="multiple static addresses"):
        _update_network_interface(factory, interface_uuid=UUID, comment="x")

    _update_mock(factory).assert_not_called()


def test_list_failure_is_returned_without_update() -> None:
    factory = _factory([], success=False)

    result = _update_network_interface(factory, interface_uuid=UUID, comment="x")

    assert result.success is False
    _update_mock(factory).assert_not_called()
