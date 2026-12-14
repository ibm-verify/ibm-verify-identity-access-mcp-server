"""Unit tests for the update_authn_mechanism wrapper (read-modify-write)."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac

MECHANISM_ID = "42"


def _mechanism(**overrides: Any) -> dict[str, Any]:
    mechanism: dict[str, Any] = {
        "id": MECHANISM_ID,
        "name": "old-name",
        "uri": "urn:old",
        "typeId": "8",
        "description": "old description",
        "predefined": True,
        "properties": [{"key": "k", "value": "v"}],
        "attributes": [{"selector": "s", "name": "n", "namespace": "ns"}],
    }
    mechanism.update(overrides)
    return mechanism


def _factory(payload: Any, success: bool = True) -> MagicMock:
    factory = MagicMock()
    factory.get_access_control.return_value.authentication.get_mechanism.return_value = MagicMock(
        success=success, json=payload
    )
    return factory


def _authn(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.authentication


def test_preserves_unsupplied_values_including_predefined() -> None:
    factory = _factory(_mechanism())

    aac._update_authn_mechanism(factory, mechanism_id=MECHANISM_ID, description="new")

    _authn(factory).get_mechanism.assert_called_once_with(id=MECHANISM_ID)
    assert _authn(factory).update_mechanism.call_args.kwargs == {
        "id": MECHANISM_ID,
        "name": "old-name",
        "uri": "urn:old",
        "type_id": "8",
        "description": "new",
        "predefined": True,
        "properties": [{"key": "k", "value": "v"}],
        "attributes": [{"selector": "s", "name": "n", "namespace": "ns"}],
    }


def test_explicit_values_override() -> None:
    factory = _factory(_mechanism())

    aac._update_authn_mechanism(
        factory,
        mechanism_id=MECHANISM_ID,
        name="n",
        uri="u",
        type_id="9",
        description="",
        predefined=False,
        properties=[],
        attributes=[],
    )

    assert _authn(factory).update_mechanism.call_args.kwargs == {
        "id": MECHANISM_ID,
        "name": "n",
        "uri": "u",
        "type_id": "9",
        "description": "",
        "predefined": False,
        "properties": [],
        "attributes": [],
    }


def test_read_failure_is_returned() -> None:
    factory = _factory(None, success=False)

    result = aac._update_authn_mechanism(factory, mechanism_id=MECHANISM_ID, name="n")

    assert result is _authn(factory).get_mechanism.return_value
    _authn(factory).update_mechanism.assert_not_called()


def test_unexpected_payload_raises() -> None:
    factory = _factory([])

    with pytest.raises(ValueError, match="Unexpected response"):
        aac._update_authn_mechanism(factory, mechanism_id=MECHANISM_ID, name="n")

    _authn(factory).update_mechanism.assert_not_called()


def test_registry_predefined_is_optional_with_no_default() -> None:
    operation = next(op for op in aac.OPERATIONS if op.name == "update_authn_mechanism")
    param = next(p for p in operation.parameters if p.name == "predefined")

    assert param.default is None
    assert param.required is False
