"""Unit tests for _create_network_interface."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry.system import (
    _create_network_interface,
)


def _factory(status_code: int) -> MagicMock:
    factory = MagicMock()
    create = factory.get_system_settings.return_value.interfaces.create_interface
    create.return_value = MagicMock(success=False, status_code=status_code)
    return factory


def test_sends_explicit_ipv4_and_ipv6() -> None:
    """The appliance returns 500 unless ipv4 and ipv6 are in the request body."""
    factory = _factory(201)

    _create_network_interface(factory, name="vlan", label="1.1", vlan_id="4000")

    kwargs = factory.get_system_settings.return_value.interfaces.create_interface.call_args.kwargs
    assert kwargs["name"] == "vlan"
    assert kwargs["label"] == "1.1"
    assert kwargs["vlan_id"] == "4000"
    assert kwargs["ipv4"]["dhcp"]["enabled"] is False
    assert kwargs["ipv4"]["addresses"] == []
    assert kwargs["ipv6"]["dhcp"]["enabled"] is False
    assert kwargs["ipv6"]["addresses"] == []


@pytest.mark.parametrize(("status_code", "expected"), [(200, True), (201, True), (500, False)])
def test_success_flag_accepts_201(status_code: int, expected: bool) -> None:
    resp = _create_network_interface(_factory(status_code), label="1.1", vlan_id="10")

    assert resp.success is expected
