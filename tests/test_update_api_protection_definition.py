"""Unit tests for the read-modify-write behaviour of _update_api_protection_definition."""

from __future__ import annotations

import copy
from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools.registry import aac

DEFINITION_ID = "2"
ENDPOINT = f"/iam/access/v8/definitions/{DEFINITION_ID}"

_DEFINITION: dict[str, Any] = {
    "id": DEFINITION_ID,
    "name": "testDefinition",
    "description": "Testing definition.",
    "tcmBehavior": "ALWAYS_PROMPT",
    "grantTypes": ["AUTHORIZATION_CODE", "CLIENT_CREDENTIALS"],
    "accessPolicyId": 12,
    "accessTokenLifetime": 3600,
    "accessTokenLength": 20,
    "authorizationCodeLifetime": 300,
    "authorizationCodeLength": 30,
    "issueRefreshToken": True,
    "refreshTokenLength": 40,
    "maxAuthorizationGrantLifetime": 604800,
    "enforceSingleUseAuthorizationGrant": False,
    "enforceSingleAccessTokenPerGrant": True,
    "enableMultipleRefreshTokensForFaultTolerance": True,
    "doNotRotateRefreshToken": False,
    "pinPolicyEnabled": True,
    "pinLength": 4,
    "tokenCharSet": "0123456789ABCDEF",
    "hashSecrets": True,
    "maxActiveSecrets": 2,
    "minSecretCharacters": 40,
    "lastmodified": "2014-01-24T04:55:02Z",
    "datecreated": "2014-01-24T04:55:02Z",
    "mappingRules": [
        {"id": 7, "type": "PRE_TOKEN_GENERATION"},
        {"id": 8, "type": "POST_TOKEN_GENERATION"},
    ],
    "oidc": {
        "enabled": True,
        "iss": "https://www.myWebSEAL.com",
        "alg": "RS256",
        "db": "rt_profile_keys",
        "cert": "server",
        "poc": "https://www.myWebSEAL.com",
        "lifetime": 3600,
        "enc": {"enabled": True, "alg": "RSA-OAEP-256", "enc": "A128CBC-HS256"},
        "attributeSources": [{"attributeName": "exampleAttribute", "attributeSourceId": "1"}],
    },
}


def _client(factory: MagicMock) -> MagicMock:
    return factory.get_access_control.return_value.api_protection._client


def _factory(payload: Any = None, status_code: int = 200, put_status: int = 204) -> MagicMock:
    factory = MagicMock()
    client = _client(factory)
    client.get_json.return_value = MagicMock(
        status_code=status_code,
        json=copy.deepcopy(_DEFINITION) if payload is None else payload,
    )
    client.put_json.return_value = MagicMock(status_code=put_status)
    return factory


def _put_body(factory: MagicMock) -> dict[str, Any]:
    client = _client(factory)
    assert client.put_json.call_args.args[0] == ENDPOINT
    return client.put_json.call_args.args[1]  # type: ignore[no-any-return]


def test_update_api_protection_definition_preserves_unsupplied_values() -> None:
    factory = _factory()

    result = aac._update_api_protection_definition(
        factory, definition_id=DEFINITION_ID, description="updated"
    )

    expected = copy.deepcopy(_DEFINITION)
    for read_only in ("id", "lastmodified", "datecreated", "mappingRules"):
        del expected[read_only]
    expected["description"] = "updated"
    assert _put_body(factory) == expected
    assert result.success is True
    _client(factory).get_json.assert_called_once_with(ENDPOINT)


def test_update_api_protection_definition_explicit_values_override() -> None:
    factory = _factory()

    aac._update_api_protection_definition(
        factory,
        definition_id=DEFINITION_ID,
        grant_types=["AUTHORIZATION_CODE"],
        issue_refresh_token=False,
        pin_policy_enabled=False,
        access_token_lifetime=1800,
    )

    body = _put_body(factory)
    assert body["grantTypes"] == ["AUTHORIZATION_CODE"]
    assert body["issueRefreshToken"] is False
    assert body["pinPolicyEnabled"] is False
    assert body["accessTokenLifetime"] == 1800
    # Settings pyivia's update_definition() cannot send are preserved.
    assert body["hashSecrets"] is True
    assert body["maxActiveSecrets"] == 2
    assert body["minSecretCharacters"] == 40
    assert body["doNotRotateRefreshToken"] is False


def test_update_api_protection_definition_merges_oidc_values() -> None:
    factory = _factory()

    aac._update_api_protection_definition(
        factory,
        definition_id=DEFINITION_ID,
        lifetime=7200,
        enc_enabled=False,
    )

    oidc = _put_body(factory)["oidc"]
    assert oidc["lifetime"] == 7200
    assert oidc["enabled"] is True
    assert oidc["iss"] == "https://www.myWebSEAL.com"
    assert oidc["alg"] == "RS256"
    assert oidc["attributeSources"] == [
        {"attributeName": "exampleAttribute", "attributeSourceId": "1"}
    ]
    assert oidc["enc"] == {"enabled": False, "alg": "RSA-OAEP-256", "enc": "A128CBC-HS256"}


def test_update_api_protection_definition_can_disable_oidc() -> None:
    factory = _factory()

    aac._update_api_protection_definition(factory, definition_id=DEFINITION_ID, oidc_enabled=False)

    assert _put_body(factory)["oidc"]["enabled"] is False


def test_update_api_protection_definition_without_oidc_sends_no_oidc() -> None:
    payload = copy.deepcopy(_DEFINITION)
    del payload["oidc"]
    factory = _factory(payload=payload)

    aac._update_api_protection_definition(
        factory, definition_id=DEFINITION_ID, description="updated"
    )

    assert "oidc" not in _put_body(factory)


def test_update_api_protection_definition_omits_null_values() -> None:
    payload = copy.deepcopy(_DEFINITION)
    del payload["accessPolicyId"]
    factory = _factory(payload=payload)

    aac._update_api_protection_definition(
        factory, definition_id=DEFINITION_ID, description="updated"
    )

    assert "accessPolicyId" not in _put_body(factory)


def test_update_api_protection_definition_put_failure_is_reported() -> None:
    factory = _factory(put_status=400)

    result = aac._update_api_protection_definition(
        factory, definition_id=DEFINITION_ID, description="updated"
    )

    assert result.success is False


def test_update_api_protection_definition_read_failure_is_returned() -> None:
    factory = _factory(status_code=404)

    result = aac._update_api_protection_definition(
        factory, definition_id=DEFINITION_ID, description="updated"
    )

    assert result is _client(factory).get_json.return_value
    assert result.success is False
    _client(factory).put_json.assert_not_called()


def test_update_api_protection_definition_unexpected_payload_raises() -> None:
    factory = _factory(payload=["unexpected"])

    with pytest.raises(ValueError, match="Unexpected response"):
        aac._update_api_protection_definition(
            factory, definition_id=DEFINITION_ID, description="updated"
        )

    _client(factory).put_json.assert_not_called()


def test_update_api_protection_definition_invalid_id_raises() -> None:
    factory = MagicMock()

    with pytest.raises(ValueError, match="must not contain"):
        aac._update_api_protection_definition(factory, definition_id="../bad")

    _client(factory).get_json.assert_not_called()
