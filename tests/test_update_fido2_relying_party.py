"""Unit tests for the read-modify-write behaviour of _update_fido2_relying_party."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac

RP_ID = "c4988274-be93-4960-bc27-592a605d82ee"

_RELYING_PARTY: dict[str, Any] = {
    "id": RP_ID,
    "name": "Example RP",
    "rpId": "example.com",
    "fidoServerOptions": {
        "origins": ["https://test.example.com", "https://another.example.com:8080"],
        "metadataSet": ["2", "4", "5"],
        "metadataSoftFail": True,
        "preferMdsOverStatic": True,
        "mdsRefresh": 9000,
        "metadataServices": ["1", "2", "3"],
        "mediatorMappingRuleId": "101",
        "attestation": {
            "statementTypes": ["basic", "self", "attCA", "anonCA", "none"],
            "statementFormats": [
                "fido-u2f",
                "packed",
                "tpm",
                "android-key",
                "android-safetynet",
                "apple",
                "none",
            ],
            "publicKeyAlgorithms": [
                "SHA256withECDSA",
                "SHA384withECDSA",
                "SHA512withECDSA",
                "SHA256withRSA",
                "SHA384withRSA",
                "SHA512withRSA",
                "SHA1withRSA",
            ],
            "compoundAttestationAllValid": True,
        },
        "android-safetynet": {
            "attestationMaxAge": 60000,
            "clockSkew": 30000,
            "ctsProfileMatch": True,
        },
        "timeout": 300,
    },
    "relyingPartyOptions": {
        "impersonationGroup": "adminGroup",
        "webauthnSpecEnforcement": True,
    },
}


def _fido2_config(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.fido2_config


def _factory(payload: Any = None, success: bool = True) -> MagicMock:
    factory = MagicMock()
    _fido2_config(factory).get_relying_party.return_value = MagicMock(
        success=success, json=_RELYING_PARTY if payload is None else payload
    )
    return factory


def test_update_fido2_relying_party_preserves_unsupplied_values() -> None:
    factory = _factory()

    aac._update_fido2_relying_party(factory, id=RP_ID, timeout=600)

    update = _fido2_config(factory).update_relying_party
    assert update.call_args.kwargs == {
        "id": RP_ID,
        "name": "Example RP",
        "rp_id": "example.com",
        "origins": ["https://test.example.com", "https://another.example.com:8080"],
        "metadata_set": ["2", "4", "5"],
        "metadata_soft_fail": True,
        "mediator_mapping_rule_id": "101",
        "attestation_statement_types": ["basic", "self", "attCA", "anonCA", "none"],
        "attestation_statement_formats": [
            "fido-u2f",
            "packed",
            "tpm",
            "android-key",
            "android-safetynet",
            "apple",
            "none",
        ],
        "attestation_public_key_algorithms": [
            "SHA256withECDSA",
            "SHA384withECDSA",
            "SHA512withECDSA",
            "SHA256withRSA",
            "SHA384withRSA",
            "SHA512withRSA",
            "SHA1withRSA",
        ],
        "attestation_android_safety_net_max_age": 60000,
        "attestation_android_safetynet_clock_skew": 30000,
        "attestation_android_safetynet_cts_match": True,
        "relying_party_impersonation_group": "adminGroup",
        "compound_all_valid": True,
        "timeout": 600,
        "metadata_services": ["1", "2", "3"],
    }


def test_update_fido2_relying_party_explicit_values_override() -> None:
    factory = _factory()

    aac._update_fido2_relying_party(
        factory,
        id=RP_ID,
        metadata_set=[],
        metadata_services=[],
        metadata_soft_fail=False,
        name="New Name",
    )

    update = _fido2_config(factory).update_relying_party
    kwargs = update.call_args.kwargs
    assert kwargs["name"] == "New Name"
    assert kwargs["metadata_set"] == []
    assert kwargs["metadata_services"] == []
    assert kwargs["metadata_soft_fail"] is False


def test_update_fido2_relying_party_safetynet_max_age_maps_to_pyivia_name() -> None:
    factory = _factory()

    aac._update_fido2_relying_party(factory, id=RP_ID, attestation_android_safetynet_max_age=1234)

    kwargs = _fido2_config(factory).update_relying_party.call_args.kwargs
    assert kwargs["attestation_android_safety_net_max_age"] == 1234


def test_update_fido2_relying_party_read_failure_is_returned() -> None:
    factory = _factory(success=False)

    result = aac._update_fido2_relying_party(factory, id=RP_ID, timeout=600)

    assert result is _fido2_config(factory).get_relying_party.return_value
    _fido2_config(factory).update_relying_party.assert_not_called()


def test_update_fido2_relying_party_invalid_id_raises() -> None:
    factory = MagicMock()

    with pytest.raises(ValueError, match="must not contain"):
        aac._update_fido2_relying_party(factory, id="../bad", timeout=600)

    _fido2_config(factory).get_relying_party.assert_not_called()
