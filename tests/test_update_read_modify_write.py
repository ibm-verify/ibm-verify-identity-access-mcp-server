"""Unit tests for the read-modify-write wrappers: static route, DNS, date/time, authn policy."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac, system

ROUTE_UUID = "route-1"


def _settings(factory: MagicMock) -> MagicMock:
    return factory.get_system_settings.return_value


def _response(payload: Any, success: bool = True) -> MagicMock:
    return MagicMock(success=success, json=payload)


# ---------------------------------------------------------------------------
# Static routes
# ---------------------------------------------------------------------------


def _route(**overrides: Any) -> dict[str, Any]:
    route: dict[str, Any] = {
        "uuid": ROUTE_UUID,
        "enabled": True,
        "address": "default",
        "maskOrPrefix": None,
        "gateway": "10.0.0.1",
        "interfaceUUID": "iface-1",
        "metric": 5,
        "table": "main",
        "comment": "old",
    }
    route.update(overrides)
    return route


def _route_factory(routes: list[dict[str, Any]], success: bool = True) -> MagicMock:
    factory = MagicMock()
    _settings(factory).static_routes.list_routes.return_value = _response(
        {"staticRoutes": routes}, success
    )
    return factory


def _route_update(factory: MagicMock) -> MagicMock:
    return _settings(factory).static_routes.update_route


def test_update_static_route_preserves_unsupplied_values_including_metric() -> None:
    factory = _route_factory([_route()])

    system._update_static_route(factory, route_uuid=ROUTE_UUID, comment="new")

    assert _route_update(factory).call_args.args == (ROUTE_UUID,)
    assert _route_update(factory).call_args.kwargs == {
        "address": "default",
        "mask_or_prefix": None,
        "enabled": True,
        "gateway": "10.0.0.1",
        "interface_uuid": "iface-1",
        "metric": 5,
        "comment": "new",
        "table": "main",
    }


def test_update_static_route_explicit_values_override() -> None:
    factory = _route_factory([_route()])

    system._update_static_route(factory, route_uuid=ROUTE_UUID, enabled=False, metric="0")

    kwargs = _route_update(factory).call_args.kwargs
    assert kwargs["enabled"] is False
    assert kwargs["metric"] == 0


def test_update_static_route_unknown_uuid_raises() -> None:
    factory = _route_factory([_route(uuid="other")])

    with pytest.raises(ValueError, match="was not found"):
        system._update_static_route(factory, route_uuid=ROUTE_UUID)

    _route_update(factory).assert_not_called()


def test_update_static_route_listing_failure_is_returned() -> None:
    factory = _route_factory([], success=False)

    result = system._update_static_route(factory, route_uuid=ROUTE_UUID)

    assert result is _settings(factory).static_routes.list_routes.return_value
    _route_update(factory).assert_not_called()


def test_update_static_route_bad_metric_raises_before_appliance_call() -> None:
    factory = _route_factory([_route()])

    with pytest.raises(ValueError, match="'metric' must be a whole number"):
        system._update_static_route(factory, route_uuid=ROUTE_UUID, metric="fast")

    _settings(factory).static_routes.list_routes.assert_not_called()


def test_create_static_route_omitted_metric_is_not_sent() -> None:
    factory = MagicMock()

    system._create_static_route(factory, address="default")

    create = _settings(factory).static_routes.create_route
    assert create.call_args.kwargs["metric"] is None


def test_create_static_route_metric_zero_is_sent() -> None:
    factory = MagicMock()

    system._create_static_route(factory, address="default", metric="0")

    assert _settings(factory).static_routes.create_route.call_args.kwargs["metric"] == 0


def test_create_static_route_bad_metric_raises() -> None:
    with pytest.raises(ValueError, match="'metric' must be a whole number"):
        system._create_static_route(MagicMock(), address="default", metric="1.5")


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

_DNS = {
    "auto": False,
    "autoFromInterface": "iface-1",
    "primaryServer": "8.8.8.8",
    "secondaryServer": "8.8.4.4",
    "tertiaryServer": None,
    "searchDomains": "example.com",
}


def _dns_factory(payload: Any = None, success: bool = True) -> MagicMock:
    factory = MagicMock()
    _settings(factory).dns.get.return_value = _response(
        _DNS if payload is None else payload, success
    )
    return factory


def test_update_dns_preserves_unsupplied_values() -> None:
    factory = _dns_factory()

    system._update_dns(factory, primary_server="1.1.1.1")

    assert _settings(factory).dns.update.call_args.kwargs == {
        "auto": False,
        "auto_from_interface": "iface-1",
        "primary_server": "1.1.1.1",
        "secondary_server": "8.8.4.4",
        "tertiary_server": None,
        "search_domains": "example.com",
    }


def test_update_dns_explicit_false_and_empty_string_override() -> None:
    factory = _dns_factory({**_DNS, "auto": True})

    system._update_dns(factory, auto=False, secondary_server="", search_domains="")

    kwargs = _settings(factory).dns.update.call_args.kwargs
    assert kwargs["auto"] is False
    assert kwargs["secondary_server"] == ""
    assert kwargs["search_domains"] == ""


def test_update_dns_read_failure_is_returned() -> None:
    factory = _dns_factory(success=False)

    result = system._update_dns(factory, primary_server="1.1.1.1")

    assert result is _settings(factory).dns.get.return_value
    _settings(factory).dns.update.assert_not_called()


def test_update_dns_unexpected_payload_raises() -> None:
    factory = _dns_factory([])

    with pytest.raises(ValueError, match="could not be read"):
        system._update_dns(factory, primary_server="1.1.1.1")

    _settings(factory).dns.update.assert_not_called()


# ---------------------------------------------------------------------------
# Date and time
# ---------------------------------------------------------------------------

_TIME = {
    "dateTime": "2026-01-01 10:00:00",
    "ntpConfig": {
        "ntpServers": [{"ntpServer": "time.ibm.com"}, {"ntpServer": "time2.ibm.com"}],
        "enableNtp": True,
        "synchIntervalMinutes": 30,
    },
    "timeZone": "Australia/Brisbane",
}


def _time_factory(payload: Any = None, success: bool = True) -> MagicMock:
    factory = MagicMock()
    _settings(factory).date_time.get.return_value = _response(
        _TIME if payload is None else payload, success
    )
    return factory


def test_update_date_time_preserves_ntp_and_zone_and_joins_servers() -> None:
    factory = _time_factory()

    system._update_date_time(factory, date_time="2026-02-02 11:00:00")

    assert _settings(factory).date_time.update.call_args.kwargs == {
        "ntp_servers": "time.ibm.com,time2.ibm.com",
        "time_zone": "Australia/Brisbane",
        "date_time": "2026-02-02 11:00:00",
        "enable_ntp": True,
    }


def test_update_date_time_explicit_values_override() -> None:
    factory = _time_factory()

    system._update_date_time(
        factory,
        date_time="2026-02-02 11:00:00",
        enable_ntp=False,
        ntp_servers="",
        time_zone="Europe/London",
    )

    kwargs = _settings(factory).date_time.update.call_args.kwargs
    assert kwargs["enable_ntp"] is False
    assert kwargs["ntp_servers"] == ""
    assert kwargs["time_zone"] == "Europe/London"


def test_update_date_time_no_ntp_servers_gives_empty_string() -> None:
    factory = _time_factory(
        {
            "dateTime": "x",
            "ntpConfig": {"ntpServers": [], "enableNtp": False},
            "timeZone": "Etc/UTC",
        }
    )

    system._update_date_time(factory, date_time="2026-02-02 11:00:00")

    kwargs = _settings(factory).date_time.update.call_args.kwargs
    assert kwargs["ntp_servers"] == ""
    assert kwargs["enable_ntp"] is False
    assert kwargs["time_zone"] == "Etc/UTC"


@pytest.mark.parametrize("zone", ["UTC", "Etc/UTC"])
def test_update_date_time_passes_utc_zone_through_unchanged(zone: str) -> None:
    factory = _time_factory()

    system._update_date_time(factory, date_time="2026-02-02 11:00:00", time_zone=zone)

    assert _settings(factory).date_time.update.call_args.kwargs["time_zone"] == zone


def test_update_date_time_read_failure_is_returned() -> None:
    factory = _time_factory(success=False)

    result = system._update_date_time(factory, date_time="2026-02-02 11:00:00")

    assert result is _settings(factory).date_time.get.return_value
    _settings(factory).date_time.update.assert_not_called()


def test_update_date_time_unexpected_payload_raises() -> None:
    factory = _time_factory([])

    with pytest.raises(ValueError, match="could not be read"):
        system._update_date_time(factory, date_time="2026-02-02 11:00:00")

    _settings(factory).date_time.update.assert_not_called()


# ---------------------------------------------------------------------------
# AAC authentication policy
# ---------------------------------------------------------------------------

POLICY_ID = "12"


def _policy(**overrides: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "id": POLICY_ID,
        "name": "old-name",
        "policy": "<Policy/>",
        "uri": "urn:old",
        "description": "old description",
        "enabled": False,
    }
    policy.update(overrides)
    return policy


def _authn_factory(payload: Any, success: bool = True) -> MagicMock:
    factory = MagicMock()
    factory.get_access_control.return_value.authentication.get_policy.return_value = _response(
        payload, success
    )
    return factory


def _authn(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.authentication


def test_update_authn_policy_preserves_disabled_state_and_unsupplied_values() -> None:
    factory = _authn_factory(_policy())

    aac._update_authn_policy(factory, policy_id=POLICY_ID, description="new description")

    _authn(factory).get_policy.assert_called_once_with(id=POLICY_ID)
    assert _authn(factory).update_policy.call_args.kwargs == {
        "id": POLICY_ID,
        "name": "old-name",
        "policy": "<Policy/>",
        "uri": "urn:old",
        "description": "new description",
        "enabled": False,
    }


def test_update_authn_policy_explicit_values_override() -> None:
    factory = _authn_factory(_policy())

    aac._update_authn_policy(
        factory, policy_id=POLICY_ID, name="n", policy="<P/>", uri="u", description="", enabled=True
    )

    assert _authn(factory).update_policy.call_args.kwargs == {
        "id": POLICY_ID,
        "name": "n",
        "policy": "<P/>",
        "uri": "u",
        "description": "",
        "enabled": True,
    }


def test_update_authn_policy_read_failure_is_returned() -> None:
    factory = _authn_factory(None, success=False)

    result = aac._update_authn_policy(factory, policy_id=POLICY_ID, description="x")

    assert result is _authn(factory).get_policy.return_value
    _authn(factory).update_policy.assert_not_called()


def test_update_authn_policy_unexpected_payload_raises() -> None:
    factory = _authn_factory([])

    with pytest.raises(ValueError, match="Unexpected response"):
        aac._update_authn_policy(factory, policy_id=POLICY_ID, description="x")

    _authn(factory).update_policy.assert_not_called()
