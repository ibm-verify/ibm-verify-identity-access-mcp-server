"""Unit tests for the update_authn_mechanism wrapper."""

from __future__ import annotations

from unittest.mock import MagicMock

from ibm_verify_identity_access_mcp_server.tools.registry import aac


def _update_mechanism(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.authentication.update_mechanism


def test_predefined_defaults_to_false() -> None:
    """A mechanism the caller updates is a custom one unless they say otherwise."""
    factory = MagicMock()

    aac._update_authn_mechanism(factory, mechanism_id="42", name="n")

    assert _update_mechanism(factory).call_args.kwargs["predefined"] is False


def test_predefined_can_be_set_to_true() -> None:
    factory = MagicMock()

    aac._update_authn_mechanism(factory, mechanism_id="42", predefined=True)

    assert _update_mechanism(factory).call_args.kwargs["predefined"] is True


def test_registry_default_matches_wrapper_default() -> None:
    operation = next(op for op in aac.OPERATIONS if op.name == "update_authn_mechanism")
    param = next(p for p in operation.parameters if p.name == "predefined")

    assert param.default is False
