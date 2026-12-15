"""
AAC / Advanced Access Control operation descriptors.
"""

from __future__ import annotations

from typing import Any

from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    _COUNT_PARAM,
    _FILTER_PARAM,
    _RULE_ID_PARAM,
    _SORT_AND_FILTER_PARAMS,
    _SORT_BY_PARAM,
    _START_PARAM,
    FactoryProtocol,
    Operation,
    OperationParam,
    _StaticResult,
)
from ibm_verify_identity_access_mcp_server.tools.utils import (
    keep_existing_value,
    validate_path_segment,
    validate_remote_path,
)

__all__ = ["OPERATIONS"]


# ---------------------------------------------------------------------------
# pyivia_call wrappers — mapping rules
# ---------------------------------------------------------------------------


def _list_runtime_parameters(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().runtime_parameters.list_parameters()


def _set_runtime_parameter(
    factory: FactoryProtocol, parameter: str = "", value: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().runtime_parameters.update_parameter(
        validate_path_segment(parameter, "parameter"), value
    )


def _list_advanced_config_properties(
    factory: FactoryProtocol, filter_expr: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_access_control().advanced_config.list_properties(filter=filter_expr)


def _update_advanced_config_property(
    factory: FactoryProtocol,
    property_id: str = "",
    value: str | None = None,
    sensitive: bool | None = None,
    **_kwargs: Any,
) -> Any:
    """Update an AAC advanced configuration property, preserving unsupplied values.

    The property may be identified by its numeric ID or its key. The appliance only accepts
    the numeric ID in the PUT URL, so the matched property's ID is always used there.

    The appliance requires "sensitive" on every PUT. If omitted, the existing sensitive
    flag is preserved via read-modify-write to avoid silently un-flagging sensitive properties.

    Raises:
        ValueError: If the property is not found or the response is invalid.
    """
    valid_id = validate_path_segment(property_id, "property_id")
    adv_cfg = factory.get_access_control().advanced_config
    listing = adv_cfg.list_properties()
    if not listing.success:
        return listing
    if not isinstance(listing.json, list):
        raise ValueError("Unexpected response when reading advanced configuration properties.")

    current: dict[str, Any] | None = next(
        (
            p
            for p in listing.json
            if isinstance(p, dict) and (str(p.get("id")) == valid_id or p.get("key") == valid_id)
        ),
        None,
    )
    if current is None:
        raise ValueError(f"Advanced configuration property '{property_id}' was not found.")

    current_id = current.get("id")
    if current_id is None:
        raise ValueError(
            f"Advanced configuration property '{property_id}' has no ID in the appliance listing."
        )
    url_id = validate_path_segment(str(current_id), "property_id")

    new_value = keep_existing_value(value, current.get("value"))
    new_sensitive = keep_existing_value(sensitive, current.get("sensitive"))

    return adv_cfg.update_property(
        url_id,
        value=new_value,
        sensitive=bool(new_sensitive),
    )


# ---- Mapping rules ----


def _list_mapping_rules(
    factory: FactoryProtocol, filter_expr: str | None = None, **_kwargs: Any
) -> Any:
    resp = factory.get_access_control().mapping_rules.list_rules(filter=filter_expr)
    if not resp.success or not isinstance(resp.json, list):
        return resp

    # Omit the (potentially large) JavaScript content; callers use get_mapping_rule for that.
    return _StaticResult(
        [
            {k: v for k, v in rule.items() if k != "content"} if isinstance(rule, dict) else rule
            for rule in resp.json
        ]
    )


def _get_mapping_rule(factory: FactoryProtocol, rule_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().mapping_rules.get_rule(
        rule_id=validate_path_segment(rule_id, "rule_id")
    )


def _create_mapping_rule(
    factory: FactoryProtocol,
    rule_name: str = "",
    category: str = "",
    content: str = "",
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().mapping_rules.create_rule(
        rule_name=rule_name, category=category, content=content
    )


def _update_mapping_rule(
    factory: FactoryProtocol, rule_id: str = "", content: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().mapping_rules.update_rule(
        validate_path_segment(rule_id, "rule_id"), content=content
    )


def _delete_mapping_rule(factory: FactoryProtocol, rule_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().mapping_rules.delete_rule(
        rule_id=validate_path_segment(rule_id, "rule_id")
    )


# ---- Authentication mechanisms ----


def _create_authn_mechanism(
    factory: FactoryProtocol,
    name: str = "",
    uri: str = "",
    type_id: str = "",
    description: str | None = None,
    properties: list | None = None,
    attributes: list | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().authentication.create_mechanism(
        name=name,
        uri=uri,
        type_id=type_id,
        description=description,
        properties=properties,
        attributes=attributes,
    )


def _list_authn_mechanisms(
    factory: FactoryProtocol, filter_expr: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_access_control().authentication.list_mechanisms(filter=filter_expr)


def _get_authn_mechanism(factory: FactoryProtocol, mechanism_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().authentication.get_mechanism(
        id=validate_path_segment(mechanism_id, "mechanism_id")
    )


def _update_authn_mechanism(
    factory: FactoryProtocol,
    mechanism_id: str = "",
    name: str | None = None,
    uri: str | None = None,
    type_id: str | None = None,
    description: str | None = None,
    predefined: bool | None = None,
    properties: list | None = None,
    attributes: list | None = None,
    **_kwargs: Any,
) -> Any:
    """Update an authentication mechanism, preserving every setting the caller did not supply.

    The appliance replaces the whole mechanism on PUT, so omitted fields (including the
    ``predefined`` flag, properties and attributes) are read from the current mechanism.

    Raises:
        ValueError: If the identifier is unsafe or the appliance returns an unexpected payload.
    """
    valid_id = validate_path_segment(mechanism_id, "mechanism_id")
    auth = factory.get_access_control().authentication
    current = auth.get_mechanism(id=valid_id)
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError(f"Unexpected response when reading authentication mechanism '{valid_id}'.")

    return auth.update_mechanism(
        id=valid_id,
        name=keep_existing_value(name, current.json.get("name")),
        uri=keep_existing_value(uri, current.json.get("uri")),
        type_id=keep_existing_value(type_id, current.json.get("typeId")),
        description=keep_existing_value(description, current.json.get("description")),
        predefined=keep_existing_value(predefined, current.json.get("predefined")),
        properties=keep_existing_value(properties, current.json.get("properties")),
        attributes=keep_existing_value(attributes, current.json.get("attributes")),
    )


def _delete_authn_mechanism(
    factory: FactoryProtocol, mechanism_id: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().authentication.delete_mechanism(
        validate_path_segment(mechanism_id, "mechanism_id")
    )


# ---- Authentication mechanism types ----


def _list_authn_mechanism_types(
    factory: FactoryProtocol, filter_expr: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_access_control().authentication.list_mechanism_types(filter=filter_expr)


def _get_authn_mechanism_type(factory: FactoryProtocol, type_id: str = "", **_kwargs: Any) -> Any:
    # pyivia has no single-type GET, so filter the listing and unwrap the one-element
    # array so the result is a single object, like the other ``get_*`` operations.
    clean_type_id = validate_path_segment(type_id, "type_id")
    resp = factory.get_access_control().authentication.list_mechanism_types(
        filter=f"id equals {clean_type_id}"
    )
    if not resp.success:
        return resp
    if not isinstance(resp.json, list) or len(resp.json) != 1:
        raise ValueError(f"Authentication mechanism type '{clean_type_id}' was not found.")
    resp.json = resp.json[0]
    return resp


# ---- Authentication policies ----


def _enable_disable_all_authn_policies(
    factory: FactoryProtocol, enabled: bool = True, **_kwargs: Any
) -> Any:
    auth = factory.get_access_control().authentication
    if enabled:
        return auth.enable_all_policies()
    return auth.disable_all_policies()


def _create_authn_policy(
    factory: FactoryProtocol,
    name: str = "",
    policy: str = "",
    uri: str = "",
    description: str | None = None,
    enabled: bool = True,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().authentication.create_policy(
        name=name,
        policy=policy,
        uri=uri,
        description=description,
        enabled=enabled,
    )


def _list_authn_policies(
    factory: FactoryProtocol, filter_expr: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_access_control().authentication.list_policies(filter=filter_expr)


def _get_authn_policy(factory: FactoryProtocol, policy_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().authentication.get_policy(
        id=validate_path_segment(policy_id, "policy_id")
    )


def _update_authn_policy(
    factory: FactoryProtocol,
    policy_id: str = "",
    name: str | None = None,
    policy: str | None = None,
    uri: str | None = None,
    description: str | None = None,
    enabled: bool | None = None,
    **_kwargs: Any,
) -> Any:
    valid_id = validate_path_segment(policy_id, "policy_id")
    auth = factory.get_access_control().authentication
    current = auth.get_policy(id=valid_id)
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError(f"Unexpected response when reading authentication policy '{valid_id}'.")

    return auth.update_policy(
        id=valid_id,
        name=keep_existing_value(name, current.json.get("name")),
        policy=keep_existing_value(policy, current.json.get("policy")),
        uri=keep_existing_value(uri, current.json.get("uri")),
        description=keep_existing_value(description, current.json.get("description")),
        enabled=keep_existing_value(enabled, current.json.get("enabled")),
    )


def _delete_authn_policy(factory: FactoryProtocol, policy_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().authentication.delete_policy(
        _id=validate_path_segment(policy_id, "policy_id")
    )


# ---- Access policies / sets / resources / obligations ----


def _list_access_policies(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().access_control.list_policies(
        sort_by=sort_by, filter=filter_expr
    )


def _list_access_policy_sets(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().access_control.list_policy_sets(
        sort_by=sort_by, filter=filter_expr
    )


def _get_access_policy_set(factory: FactoryProtocol, set_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().access_control.get_policy_set(
        validate_path_segment(set_id, "set_id")
    )


def _list_access_resources(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().access_control.list_resources(
        sort_by=sort_by, filter=filter_expr
    )


def _list_access_obligations(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().access_control.list_obligations(
        sort_by=sort_by, filter=filter_expr
    )


# ---- API protection (OAuth/OIDC) ----


def _list_api_protection_clients(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    count: str | None = None,
    start: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().api_protection.list_clients(
        sort_by=sort_by, count=count, start=start, filter=filter_expr
    )


def _list_api_protection_definitions(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    count: str | None = None,
    start: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().api_protection.list_definitions(
        sort_by=sort_by, count=count, start=start, filter=filter_expr
    )


def _get_valid_grant_types(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    # pyivia returns a plain list, not a response object.
    # _StaticResult wraps it so ivia_execute can call resp.success / resp.data uniformly.
    grant_types = factory.get_access_control().api_protection.get_valid_grant_types()
    return _StaticResult(grant_types)


def _create_api_protection_client(
    factory: FactoryProtocol,
    name: str = "",
    definition: str = "",
    company_name: str = "",
    redirect_uri: str | None = None,
    company_url: str | None = None,
    contact_person: str | None = None,
    contact_type: str | None = None,
    email: str | None = None,
    phone: str | None = None,
    other_info: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    require_pkce_verification: bool | None = None,
    encryption_db: str | None = None,
    encryption_cert: str | None = None,
    jwks_uri: str | None = None,
    introspect_with_secret: bool | None = None,
    exts: dict | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().api_protection.create_client(
        name=name,
        definition=definition,
        company_name=company_name,
        redirect_uri=redirect_uri,
        company_url=company_url,
        contact_person=contact_person,
        contact_type=contact_type,
        email=email,
        phone=phone,
        other_info=other_info,
        client_id=client_id,
        client_secret=client_secret,
        require_pkce_verification=require_pkce_verification,
        encryption_db=encryption_db,
        encryption_cert=encryption_cert,
        jwks_uri=jwks_uri,
        introspect_with_secret=introspect_with_secret,
        exts=exts,
    )


def _create_api_protection_definition(
    factory: FactoryProtocol,
    name: str = "",
    grant_types: list | None = None,
    tcm_behavior: str = "NEVER_PROMPT",
    description: str | None = None,
    access_policy_id: int | None = None,
    access_token_lifetime: int | None = None,
    access_token_length: int | None = None,
    enforce_single_use_authorization_grant: bool | None = None,
    authorization_code_lifetime: int | None = None,
    authorization_code_length: int | None = None,
    issue_refresh_token: bool | None = None,
    refresh_token_length: int | None = None,
    max_authorization_grant_lifetime: int | None = None,
    enforce_single_access_token_per_grant: bool | None = None,
    enable_multiple_refresh_tokens_for_fault_tolerance: bool | None = None,
    pin_policy_enabled: bool | None = None,
    pin_length: int | None = None,
    token_char_set: str | None = None,
    oidc_enabled: bool = False,
    iss: str | None = None,
    poc: str | None = None,
    lifetime: int | None = None,
    alg: str | None = None,
    db: str | None = None,
    cert: str | None = None,
    enc_enabled: bool = False,
    enc_alg: str | None = None,
    enc_enc: str | None = None,
    attribute_sources: list | None = None,
    hash_secrets: bool | None = None,
    max_active_secrets: int | None = None,
    min_secret_len: int | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().api_protection.create_definition(
        name=name,
        grant_types=grant_types or [],
        tcm_behavior=tcm_behavior,
        description=description,
        access_policy_id=access_policy_id,
        access_token_lifetime=access_token_lifetime,
        access_token_length=access_token_length,
        enforce_single_use_authorization_grant=enforce_single_use_authorization_grant,
        authorization_code_lifetime=authorization_code_lifetime,
        authorization_code_length=authorization_code_length,
        issue_refresh_token=issue_refresh_token,
        refresh_token_length=refresh_token_length,
        max_authorization_grant_lifetime=max_authorization_grant_lifetime,
        enforce_single_access_token_per_grant=enforce_single_access_token_per_grant,
        enable_multiple_refresh_tokens_for_fault_tolerance=enable_multiple_refresh_tokens_for_fault_tolerance,
        pin_policy_enabled=pin_policy_enabled,
        pin_length=pin_length,
        token_char_set=token_char_set,
        oidc_enabled=oidc_enabled,
        iss=iss,
        poc=poc,
        lifetime=lifetime,
        alg=alg,
        db=db,
        cert=cert,
        enc_enabled=enc_enabled,
        enc_alg=enc_alg,
        enc_enc=enc_enc,
        attribute_sources=attribute_sources,
        hash_secrets=hash_secrets,
        max_active_secrets=max_active_secrets,
        min_secret_len=min_secret_len,
    )


# Read-only fields returned by GET /iam/access/v8/definitions/{id} that must not be sent back.
_API_PROTECTION_DEFINITION_READ_ONLY_FIELDS = ("id", "lastmodified", "datecreated", "mappingRules")


def _update_api_protection_definition(
    factory: FactoryProtocol,
    definition_id: str = "",
    name: str | None = None,
    grant_types: list | None = None,
    tcm_behavior: str | None = None,
    description: str | None = None,
    access_policy_id: int | None = None,
    access_token_lifetime: int | None = None,
    access_token_length: int | None = None,
    enforce_single_use_authorization_grant: bool | None = None,
    authorization_code_lifetime: int | None = None,
    authorization_code_length: int | None = None,
    issue_refresh_token: bool | None = None,
    refresh_token_length: int | None = None,
    max_authorization_grant_lifetime: int | None = None,
    enforce_single_access_token_per_grant: bool | None = None,
    enable_multiple_refresh_tokens_for_fault_tolerance: bool | None = None,
    pin_policy_enabled: bool | None = None,
    pin_length: int | None = None,
    token_char_set: str | None = None,
    oidc_enabled: bool | None = None,
    iss: str | None = None,
    poc: str | None = None,
    lifetime: int | None = None,
    alg: str | None = None,
    db: str | None = None,
    cert: str | None = None,
    enc_enabled: bool | None = None,
    enc_alg: str | None = None,
    enc_enc: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update an API protection definition, preserving unsupplied values.

    The appliance replaces the whole definition on PUT and rejects bodies that drop
    settings such as ``hashSecrets``. pyivia's ``update_definition()`` cannot send those
    settings, so the current definition is read, the supplied values are merged into it and
    the complete body is sent with the REST client.

    Raises:
        ValueError: If the identifier is unsafe or the appliance returns an unexpected payload.
    """
    valid_id = validate_path_segment(definition_id, "definition_id")
    client = factory.get_access_control().api_protection._client
    endpoint = f"/iam/access/v8/definitions/{valid_id}"

    current = client.get_json(endpoint)
    current.success = current.status_code == 200
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError(
            f"Unexpected response when reading API protection definition '{valid_id}'."
        )

    body: dict[str, Any] = {
        k: v
        for k, v in current.json.items()
        if k not in _API_PROTECTION_DEFINITION_READ_ONLY_FIELDS
    }
    overrides = {
        "name": name,
        "grantTypes": grant_types,
        "tcmBehavior": tcm_behavior,
        "description": description,
        "accessPolicyId": access_policy_id,
        "accessTokenLifetime": access_token_lifetime,
        "accessTokenLength": access_token_length,
        "enforceSingleUseAuthorizationGrant": enforce_single_use_authorization_grant,
        "authorizationCodeLifetime": authorization_code_lifetime,
        "authorizationCodeLength": authorization_code_length,
        "issueRefreshToken": issue_refresh_token,
        "refreshTokenLength": refresh_token_length,
        "maxAuthorizationGrantLifetime": max_authorization_grant_lifetime,
        "enforceSingleAccessTokenPerGrant": enforce_single_access_token_per_grant,
        "enableMultipleRefreshTokensForFaultTolerance": (
            enable_multiple_refresh_tokens_for_fault_tolerance
        ),
        "pinPolicyEnabled": pin_policy_enabled,
        "pinLength": pin_length,
        "tokenCharSet": token_char_set,
    }
    for key, value in overrides.items():
        merged = keep_existing_value(value, body.get(key))
        if merged is not None:
            body[key] = merged

    oidc: dict[str, Any] = dict(body.get("oidc") or {})
    oidc_overrides = {
        "enabled": oidc_enabled,
        "iss": iss,
        "poc": poc,
        "lifetime": lifetime,
        "alg": alg,
        "db": db,
        "cert": cert,
    }
    for key, value in oidc_overrides.items():
        if value is not None:
            oidc[key] = value
    enc: dict[str, Any] = dict(oidc.get("enc") or {})
    for key, value in {"enabled": enc_enabled, "alg": enc_alg, "enc": enc_enc}.items():
        if value is not None:
            enc[key] = value
    if enc:
        oidc["enc"] = enc
    if oidc:
        body["oidc"] = oidc

    response = client.put_json(endpoint, body)
    response.success = response.status_code == 204
    return response


# ---- Attributes / matchers ----


def _list_attributes(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    count: str | None = None,
    start: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().attributes.list_attributes(
        sort_by=sort_by, count=count, start=start, filter=filter_expr
    )


def _get_attribute(factory: FactoryProtocol, attribute_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().attributes.get_attribute(
        validate_path_segment(attribute_id, "attribute_id")
    )


def _list_attribute_matchers(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().attributes.list_attribute_matchers(
        sort_by=sort_by, filter=filter_expr
    )


# ---- FIDO2 ----


def _list_fido2_relying_parties(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.list_relying_parties()


def _get_fido2_relying_party(
    factory: FactoryProtocol,
    id: str = "",  # noqa: A002 - matches the operation parameter name
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().fido2_config.get_relying_party(
        validate_path_segment(id, "id")
    )


def _list_fido2_metadata(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.list_metadata()


def _get_fido2_metadata(factory: FactoryProtocol, metadata_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.get_metadata(
        validate_path_segment(metadata_id, "metadata_id")
    )


def _list_fido2_mediators(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.list_mediators()


def _get_fido2_mediator(factory: FactoryProtocol, mediator_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.get_mediator(
        validate_path_segment(mediator_id, "mediator_id")
    )


def _list_fido2_metadata_services(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.list_metadata_services()


def _get_fido2_metadata_service(factory: FactoryProtocol, mds_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.get_metadata_service(
        validate_path_segment(mds_id, "mds_id")
    )


# ---- FIDO2 write operations ----


def _create_fido2_relying_party(
    factory: FactoryProtocol,
    name: str = "",
    rp_id: str = "",
    origins: list | None = None,
    metadata_set: list | None = None,
    metadata_soft_fail: bool = True,
    mediator_mapping_rule_id: str | None = None,
    attestation_statement_types: list | None = None,
    attestation_statement_formats: list | None = None,
    attestation_public_key_algorithms: list | None = None,
    attestation_android_safetynet_max_age: int | None = None,
    attestation_android_safetynet_clock_skew: int | None = None,
    attestation_android_safetynet_cts_match: bool | None = None,
    relying_party_impersonation_group: str | None = None,
    compound_all_valid: bool | None = None,
    timeout: int | None = None,
    metadata_services: list | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().fido2_config.create_relying_party(
        name=name,
        rp_id=rp_id,
        origins=origins,
        metadata_set=metadata_set if metadata_set is not None else [],
        metadata_soft_fail=metadata_soft_fail,
        mediator_mapping_rule_id=mediator_mapping_rule_id,
        attestation_statement_types=attestation_statement_types,
        attestation_statement_formats=attestation_statement_formats,
        attestation_public_key_algorithms=attestation_public_key_algorithms,
        attestation_android_safetynet_max_age=attestation_android_safetynet_max_age,
        attestation_android_safetynet_clock_skew=attestation_android_safetynet_clock_skew,
        attestation_android_safetynet_cts_match=attestation_android_safetynet_cts_match,
        relying_party_impersonation_group=relying_party_impersonation_group,
        compound_all_valid=compound_all_valid,
        timeout=timeout,
        metadata_services=metadata_services if metadata_services is not None else [],
    )


def _update_fido2_relying_party(
    factory: FactoryProtocol,
    id: str = "",  # noqa: A002 - matches the operation parameter name
    name: str | None = None,
    rp_id: str | None = None,
    origins: list | None = None,
    metadata_set: list | None = None,
    metadata_soft_fail: bool | None = None,
    mediator_mapping_rule_id: str | None = None,
    attestation_statement_types: list | None = None,
    attestation_statement_formats: list | None = None,
    attestation_public_key_algorithms: list | None = None,
    attestation_android_safetynet_max_age: int | None = None,
    attestation_android_safetynet_clock_skew: int | None = None,
    attestation_android_safetynet_cts_match: bool | None = None,
    relying_party_impersonation_group: str | None = None,
    compound_all_valid: bool | None = None,
    timeout: int | None = None,
    metadata_services: list | None = None,
    **_kwargs: Any,
) -> Any:
    valid_id = validate_path_segment(id, "id")
    fido2 = factory.get_access_control().fido2_config
    current = fido2.get_relying_party(valid_id)
    if not current.success:
        return current

    current_data: dict[str, Any] = current.json or {}
    fido_options = current_data.get("fidoServerOptions") or {}
    attestation = fido_options.get("attestation") or {}
    safetynet = fido_options.get("android-safetynet") or {}
    rp_options = current_data.get("relyingPartyOptions") or {}

    return fido2.update_relying_party(
        id=valid_id,
        name=keep_existing_value(name, current_data.get("name")),
        rp_id=keep_existing_value(rp_id, current_data.get("rpId")),
        origins=keep_existing_value(origins, fido_options.get("origins")),
        metadata_set=keep_existing_value(metadata_set, fido_options.get("metadataSet")),
        metadata_soft_fail=keep_existing_value(
            metadata_soft_fail, fido_options.get("metadataSoftFail")
        ),
        mediator_mapping_rule_id=keep_existing_value(
            mediator_mapping_rule_id, fido_options.get("mediatorMappingRuleId")
        ),
        attestation_statement_types=keep_existing_value(
            attestation_statement_types, attestation.get("statementTypes")
        ),
        attestation_statement_formats=keep_existing_value(
            attestation_statement_formats, attestation.get("statementFormats")
        ),
        attestation_public_key_algorithms=keep_existing_value(
            attestation_public_key_algorithms, attestation.get("publicKeyAlgorithms")
        ),
        # pyivia spells this keyword argument "safety_net".
        attestation_android_safety_net_max_age=keep_existing_value(
            attestation_android_safetynet_max_age, safetynet.get("attestationMaxAge")
        ),
        attestation_android_safetynet_clock_skew=keep_existing_value(
            attestation_android_safetynet_clock_skew, safetynet.get("clockSkew")
        ),
        attestation_android_safetynet_cts_match=keep_existing_value(
            attestation_android_safetynet_cts_match, safetynet.get("ctsProfileMatch")
        ),
        relying_party_impersonation_group=keep_existing_value(
            relying_party_impersonation_group, rp_options.get("impersonationGroup")
        ),
        compound_all_valid=keep_existing_value(
            compound_all_valid, attestation.get("compoundAttestationAllValid")
        ),
        timeout=keep_existing_value(timeout, fido_options.get("timeout")),
        metadata_services=keep_existing_value(
            metadata_services, fido_options.get("metadataServices")
        ),
    )


def _delete_fido2_relying_party(
    factory: FactoryProtocol,
    id: str = "",  # noqa: A002 - matches the operation parameter name
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().fido2_config.delete_relying_party(
        validate_path_segment(id, "id")
    )


def _delete_fido2_metadata(factory: FactoryProtocol, metadata_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.delete_metadata(
        validate_path_segment(metadata_id, "metadata_id")
    )


def _delete_fido2_mediator(factory: FactoryProtocol, mediator_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().fido2_config.delete_mediator(
        validate_path_segment(mediator_id, "mediator_id")
    )


def _create_fido2_metadata_service(
    factory: FactoryProtocol,
    url: str = "",
    retry_interval: int | None = None,
    jws_truststore: str | None = None,
    truststore: str | None = None,
    mds_username: str | None = None,
    mds_password: str | None = None,
    keystore: str | None = None,
    certificate: str | None = None,
    protocol: str | None = None,
    mds_timeout: int | None = None,
    proxy: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().fido2_config.create_metadata_service(
        url=url,
        retry_interval=retry_interval,
        jws_truststore=jws_truststore,
        truststore=truststore,
        username=mds_username,
        password=mds_password,
        keystore=keystore,
        certificate=certificate,
        protocol=protocol,
        timeout=mds_timeout,
        proxy=proxy,
    )


def _update_fido2_metadata_service(
    factory: FactoryProtocol,
    mds_id: str = "",
    url: str | None = None,
    retry_interval: int | None = None,
    jws_truststore: str | None = None,
    truststore: str | None = None,
    mds_username: str | None = None,
    mds_password: str | None = None,
    keystore: str | None = None,
    certificate: str | None = None,
    protocol: str | None = None,
    mds_timeout: int | None = None,
    proxy: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update a FIDO2 metadata service, preserving every setting the caller did not supply.

    The appliance replaces the whole metadata service on PUT, so omitted settings
    (including the HTTP headers, which this operation cannot set) are read from the
    current configuration.

    Raises:
        ValueError: If the identifier is unsafe or the appliance returns an unexpected payload.
    """
    valid_id = validate_path_segment(mds_id, "mds_id")
    fido2 = factory.get_access_control().fido2_config
    current = fido2.get_metadata_service(valid_id)
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError(f"Unexpected response when reading FIDO2 metadata service '{valid_id}'.")

    return fido2.update_metadata_service(
        mds_id=valid_id,
        url=keep_existing_value(url, current.json.get("url")),
        retry_interval=keep_existing_value(retry_interval, current.json.get("retryInterval")),
        jws_truststore=keep_existing_value(jws_truststore, current.json.get("jwsTruststore")),
        truststore=keep_existing_value(
            truststore, current.json.get("truststore", current.json.get("trustStore"))
        ),
        username=keep_existing_value(mds_username, current.json.get("username")),
        password=keep_existing_value(mds_password, current.json.get("password")),
        keystore=keep_existing_value(keystore, current.json.get("keystore")),
        certificate=keep_existing_value(certificate, current.json.get("certificate")),
        protocol=keep_existing_value(protocol, current.json.get("protocol")),
        timeout=keep_existing_value(mds_timeout, current.json.get("timeout")),
        proxy=keep_existing_value(proxy, current.json.get("proxy")),
        headers=current.json.get("headers") or [],
    )


def _delete_fido2_metadata_service(
    factory: FactoryProtocol, mds_id: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().fido2_config.delete_metadata_service(
        validate_path_segment(mds_id, "mds_id")
    )


def _list_fido2_registrations(
    factory: FactoryProtocol,
    fido2_username: str | None = None,
    credential_id: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().fido2_registrations.list_registrations(
        username=(
            None
            if fido2_username is None
            else validate_path_segment(fido2_username, "fido2_username")
        ),
        credential_id=(
            None if credential_id is None else validate_path_segment(credential_id, "credential_id")
        ),
    )


def _get_fido2_registration(
    factory: FactoryProtocol, credential_id: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().fido2_registrations.get_registration(
        validate_path_segment(credential_id, "credential_id")
    )


# ---- PIPs ----


def _list_pips(
    factory: FactoryProtocol,
    sort_by: str | None = None,
    filter_expr: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().pip.list_pips(sort_by=sort_by, filter=filter_expr)


def _get_pip(factory: FactoryProtocol, pip_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().pip.get_pip(validate_path_segment(pip_id, "pip_id"))


# ---- Push notification ----


def _list_push_notification_providers(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().push_notification.list_providers()


def _get_push_notification_provider(
    factory: FactoryProtocol, pnr_id: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().push_notification.get_provider(
        validate_path_segment(pnr_id, "pnr_id")
    )


# ---- Risk profiles ----


def _list_risk_profiles(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().risk_profiles.list_profiles()


def _get_risk_profile(factory: FactoryProtocol, profile_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().risk_profiles.get_profile(
        validate_path_segment(profile_id, "profile_id")
    )


# ---- SCIM ----


def _get_scim_config(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().scim_config.get_config()


def _get_scim_schema(factory: FactoryProtocol, schema_name: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().scim_config.get_schema(
        validate_path_segment(schema_name, "schema_name")
    )


def _get_scim_general_config(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().scim_config.get_general_config()


# ---- Server connections ----


def _list_all_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_all()


def _list_jdbc_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_jdbc()


def _list_web_service_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_web_service()


def _list_ldap_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_ldap()


def _list_smtp_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_smtp()


def _list_ci_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_ci()


def _list_runtime_server_connections(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_access_control().server_connections.list_runtime()


def _create_ldap_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    connection_host_name: str = "",
    connection_host_port: int | None = None,
    connection_bind_dn: str = "",
    connection_bind_pwd: str = "",
    connection_ssl: bool | None = None,
    connection_ssl_truststore: str = "",
    connection_ssl_auth_key: str = "",
    connect_timeout: int | None = None,
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().server_connections.create_ldap(
        name=name or None,
        description=description or None,
        locked=locked,
        connection_host_name=connection_host_name or None,
        connection_bind_dn=connection_bind_dn or None,
        connection_bind_pwd=connection_bind_pwd or None,
        connection_ssl_truststore=connection_ssl_truststore or None,
        connection_ssl_auth_key=connection_ssl_auth_key or None,
        connection_host_port=connection_host_port,
        connection_ssl=connection_ssl,
        connect_timeout=connect_timeout,
    )


def _create_smtp_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    connection_host_name: str = "",
    connection_host_port: int | None = None,
    connection_ssl: bool | None = None,
    connection_user: str = "",
    connection_password: str = "",
    connect_timeout: int | None = None,
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().server_connections.create_smtp(
        name=name or None,
        description=description or None,
        locked=locked,
        connect_timeout=connect_timeout,
        connection_host_name=connection_host_name or None,
        connection_host_port=connection_host_port,
        connection_ssl=connection_ssl,
        connection_user=connection_user or None,
        connection_password=connection_password or None,
    )


def _create_ci_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    connection_host_name: str = "",
    connection_client_id: str = "",
    connection_client_secret: str = "",
    connection_ssl_truststore: str = "",
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().server_connections.create_ci(
        name=name or None,
        description=description or None,
        locked=locked,
        connection_host_name=connection_host_name or None,
        connection_client_id=connection_client_id or None,
        connection_client_secret=connection_client_secret or None,
        connection_ssl_truststore=connection_ssl_truststore or None,
    )


def _create_web_service_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    connection_url: str = "",
    connection_user: str = "",
    connection_password: str = "",
    connection_ssl: bool | None = None,
    connection_ssl_truststore: str = "",
    connection_ssl_auth_key: str = "",
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().server_connections.create_web_service(
        name=name or None,
        description=description or None,
        locked=locked,
        connection_url=connection_url or None,
        connection_user=connection_user or None,
        connection_password=connection_password or None,
        connection_ssl_truststore=connection_ssl_truststore or None,
        connection_ssl_auth_key=connection_ssl_auth_key or None,
        connection_ssl=connection_ssl,
    )


def _create_jdbc_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    database_type: str = "",
    connection_jndi: str = "",
    connection_host_name: str = "",
    connection_port: int | None = None,
    connection_ssl: bool | None = None,
    connection_user: str = "",
    connection_password: str = "",
    connection_database_name: str = "",
    connection_service_name: str = "",
    connection_type: str = "",
    connection_max_pool_size: int | None = None,
    connection_min_pool_size: int | None = None,
    connection_connection_timeout: int | None = None,
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_access_control().server_connections.create_jdbc(
        name=name or None,
        description=description or None,
        locked=locked,
        database_type=database_type or None,
        connection_jndi=connection_jndi or None,
        connection_host_name=connection_host_name or None,
        connection_port=connection_port,
        connection_ssl=connection_ssl,
        connection_user=connection_user or None,
        connection_password=connection_password or None,
        connection_database_name=connection_database_name or None,
        connection_service_name=connection_service_name or None,
        connection_type=connection_type or None,
        connection_max_pool_size=connection_max_pool_size,
        connection_min_pool_size=connection_min_pool_size,
        connection_connection_timeout=connection_connection_timeout,
    )


def _create_runtime_server_connection(
    factory: FactoryProtocol,
    name: str = "",
    description: str = "",
    connection_bind_dn: str = "",
    connection_bind_pwd: str = "",
    connection_ssl: bool | None = None,
    connection_ssl_truststore: str = "",
    connection_ssl_auth_key: str = "",
    connect_timeout: int | None = None,
    locked: bool | None = None,
    **_kwargs: Any,
) -> Any:
    # create_isam_runtime is only available on ServerConnections9050 (IVIA 9.0.5.0+).
    # The base ServerConnections class does not have this method; calling it on an
    # older appliance will raise AttributeError which ivia_execute surfaces as an error.
    return factory.get_access_control().server_connections.create_isam_runtime(
        name=name or None,
        description=description or None,
        locked=locked,
        connection_bind_dn=connection_bind_dn or None,
        connection_bind_pwd=connection_bind_pwd or None,
        connection_ssl_truststore=connection_ssl_truststore or None,
        connection_ssl_auth_key=connection_ssl_auth_key or None,
        connection_ssl=connection_ssl,
        connect_timeout=connect_timeout,
    )


# ---- Template files ----


def _get_template_files_directory(
    factory: FactoryProtocol, path: str = "", recursive: bool | None = None, **_kwargs: Any
) -> Any:
    directory = validate_remote_path(path.rstrip("/\\"), "path") if path.strip("/\\ ") else ""
    return factory.get_access_control().template_files.get_directory(directory, recursive=recursive)


def _get_template_file(
    factory: FactoryProtocol, path: str = "", file_name: str = "", **_kwargs: Any
) -> Any:
    directory = validate_remote_path(path.rstrip("/\\"), "path") if path.strip("/\\ ") else ""
    return factory.get_access_control().template_files.get_file(
        directory, validate_path_segment(file_name, "file_name")
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = [
    # ---- Runtime parameters ----
    Operation(
        name="list_runtime_parameters",
        description="List all AAC/Federation Runtime tuning parameters and their current values.",
        category="AAC / Runtime",
        tags=["aac", "runtime", "parameter", "tuning", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_runtime_parameters,
    ),
    Operation(
        name="set_runtime_parameter",
        description=(
            "Update a single AAC/Federation Runtime tuning parameter. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Runtime",
        tags=["aac", "runtime", "parameter", "tuning", "update", "set"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="parameter",
                type="str",
                required=True,
                default=None,
                description='The name of the runtime tuning parameter to update (e.g. "max_session_lifetime")',
            ),
            OperationParam(
                name="value",
                type="str",
                required=True,
                default=None,
                description="The new value to set for the parameter",
            ),
        ],
        pyivia_call=_set_runtime_parameter,
        confirmation_message=(
            "This will update the runtime tuning parameter. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Advanced config ----
    Operation(
        name="list_advanced_config_properties",
        description=(
            "List AAC advanced configuration properties (override-configs). "
            "Optional filter expression narrows results."
        ),
        category="AAC / Configuration",
        tags=["aac", "advanced", "configuration", "property", "override", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_FILTER_PARAM],
        pyivia_call=_list_advanced_config_properties,
    ),
    Operation(
        name="update_advanced_config_property",
        description=(
            "Update an AAC advanced configuration property, identified by its numeric ID "
            "or its key. A deploy is required for the change to take effect."
        ),
        category="AAC / Configuration",
        tags=["aac", "advanced", "configuration", "property", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="property_id",
                type="str",
                required=True,
                default=None,
                description=(
                    'The numeric ID (e.g. "10601") or the key (e.g. "otp.usc.legacyBehavior") '
                    "of the advanced configuration property; a key is resolved to its ID"
                ),
            ),
            OperationParam(
                name="value",
                type="str",
                required=True,
                default=None,
                description="The new value to set for the property",
            ),
            OperationParam(
                name="sensitive",
                type="bool | None",
                required=False,
                default=None,
                description=(
                    "Set to True to obfuscate the value from logs and audit records, "
                    "or False to disable obfuscation (omitted: preserve current setting)"
                ),
            ),
        ],
        pyivia_call=_update_advanced_config_property,
        confirmation_message=(
            "This will update the advanced configuration property. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Mapping rules ----
    Operation(
        name="list_mapping_rules",
        description=(
            "List all AAC JavaScript mapping rules (metadata only; the JavaScript content is "
            "omitted — use get_mapping_rule to retrieve it). Optional filter narrows results."
        ),
        category="AAC / Mapping Rules",
        tags=["aac", "mapping", "rule", "javascript", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_FILTER_PARAM],
        pyivia_call=_list_mapping_rules,
    ),
    Operation(
        name="get_mapping_rule",
        description="Get the full content and metadata of a single AAC mapping rule by its ID.",
        category="AAC / Mapping Rules",
        tags=["aac", "mapping", "rule", "javascript", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_RULE_ID_PARAM],
        pyivia_call=_get_mapping_rule,
    ),
    Operation(
        name="create_mapping_rule",
        description=(
            "Create a new AAC JavaScript mapping rule with the given name, category and "
            "JavaScript content. A deploy is required."
        ),
        category="AAC / Mapping Rules",
        tags=["aac", "mapping", "rule", "javascript", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="rule_name",
                type="str",
                required=True,
                default=None,
                description="The name of the new mapping rule",
            ),
            OperationParam(
                name="category",
                type="str",
                required=True,
                default=None,
                description=(
                    "The mapping rule category, e.g. 'InfoMap', 'AuthSVC', 'OAUTH', 'OTP', "
                    "'OIDC' or 'SAML2_0'"
                ),
            ),
            OperationParam(
                name="content",
                type="str",
                required=True,
                default=None,
                description="The JavaScript content of the new mapping rule",
            ),
        ],
        pyivia_call=_create_mapping_rule,
        confirmation_message=(
            "This will create a new mapping rule. A deploy will be required. "
            "Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="update_mapping_rule",
        description=(
            "Replace the JavaScript content of an existing mapping rule. "
            "Name and category are unchanged. A deploy is required."
        ),
        category="AAC / Mapping Rules",
        tags=["aac", "mapping", "rule", "javascript", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            _RULE_ID_PARAM,
            OperationParam(
                name="content",
                type="str",
                required=True,
                default=None,
                description="The new JavaScript content for the mapping rule",
            ),
        ],
        pyivia_call=_update_mapping_rule,
        confirmation_message=(
            "This will replace the content of the mapping rule. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_mapping_rule",
        description=(
            "Permanently delete an existing AAC mapping rule. This action cannot be undone."
        ),
        category="AAC / Mapping Rules",
        tags=["aac", "mapping", "rule", "javascript", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS) + [_RULE_ID_PARAM],
        pyivia_call=_delete_mapping_rule,
        confirmation_message=(
            "This will permanently delete the mapping rule. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
    # ---- Authentication mechanisms ----
    Operation(
        name="create_authn_mechanism",
        description=(
            "Create a new AAC Authentication Mechanism inheriting from the specified type. "
            "A deploy is required."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "authentication", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Name of the new mechanism",
            ),
            OperationParam(
                name="uri",
                type="str",
                required=True,
                default=None,
                description='URI identifying the mechanism (e.g. "urn:ibm:security:authentication:asf:mechanism:password")',
            ),
            OperationParam(
                name="type_id",
                type="str",
                required=True,
                default=None,
                description="ID of the mechanism type to inherit from",
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="Optional description",
            ),
            OperationParam(
                name="properties",
                type="list | None",
                required=False,
                default=None,
                description='Mechanism properties as [{"key": "k", "value": "v"}, ...]',
            ),
            OperationParam(
                name="attributes",
                type="list | None",
                required=False,
                default=None,
                description='Context attributes to retrieve as [{"selector": ..., "namespace": ..., "name": ...}, ...]',
            ),
        ],
        pyivia_call=_create_authn_mechanism,
        confirmation_message=(
            "This will create a new authentication mechanism. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="list_authn_mechanisms",
        description=(
            "List all AAC Authentication Mechanisms. "
            "Use get_authn_mechanism for full details of a specific mechanism."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "authentication", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_FILTER_PARAM],
        pyivia_call=_list_authn_mechanisms,
    ),
    Operation(
        name="get_authn_mechanism",
        description="Get the full configuration of a single AAC Authentication Mechanism by its ID.",
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "authentication", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mechanism_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the authentication mechanism to retrieve",
            ),
        ],
        pyivia_call=_get_authn_mechanism,
    ),
    Operation(
        name="list_authn_mechanism_types",
        description=(
            "List all AAC Authentication Mechanism types available on the appliance. "
            "Mechanism types are the built-in templates from which mechanisms are created."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "type", "authentication", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_FILTER_PARAM],
        pyivia_call=_list_authn_mechanism_types,
    ),
    Operation(
        name="get_authn_mechanism_type",
        description="Get the configuration of a single AAC Authentication Mechanism type by its ID.",
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "type", "authentication", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="type_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the authentication mechanism type to retrieve",
            ),
        ],
        pyivia_call=_get_authn_mechanism_type,
    ),
    Operation(
        name="update_authn_mechanism",
        description="Update an existing AAC Authentication Mechanism. A deploy is required.",
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "authentication", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mechanism_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the mechanism to update",
            ),
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description="New name for the mechanism",
            ),
            OperationParam(
                name="uri",
                type="str | None",
                required=False,
                default=None,
                description="New URI for the mechanism",
            ),
            OperationParam(
                name="type_id",
                type="str | None",
                required=False,
                default=None,
                description="ID of the mechanism type to inherit from",
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="New description",
            ),
            OperationParam(
                name="predefined",
                type="bool | None",
                required=False,
                default=None,
                description=(
                    "Whether this is a pre-defined mechanism. "
                    "Keeps the current value when not supplied."
                ),
            ),
            OperationParam(
                name="properties",
                type="list | None",
                required=False,
                default=None,
                description="Updated mechanism properties",
            ),
            OperationParam(
                name="attributes",
                type="list | None",
                required=False,
                default=None,
                description="Updated context attributes",
            ),
        ],
        pyivia_call=_update_authn_mechanism,
        confirmation_message=(
            "This will update authentication mechanism '{mechanism_id}' with: name '{name}', "
            "URI '{uri}', type ID '{type_id}', description '{description}'. "
            "Settings shown as '(not supplied)' keep their current values. "
            "Supplied properties and attributes replace the existing ones. "
            "WARNING: an incorrect URI, type, property or attribute can break the "
            "authentication policies that use this mechanism and prevent users, or "
            "administrators, from signing in (lockout risk). "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_authn_mechanism",
        description=(
            "Delete an AAC Authentication Mechanism. "
            "Only non-predefined mechanisms can be deleted. "
            "This action cannot be undone."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "mechanism", "authentication", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mechanism_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the mechanism to delete",
            ),
        ],
        pyivia_call=_delete_authn_mechanism,
        confirmation_message=(
            "This will permanently delete the authentication mechanism. "
            "Only non-predefined mechanisms can be deleted. This action cannot be undone. "
            "Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Authentication policies ----
    Operation(
        name="create_authn_policy",
        description=(
            "Create a new AAC Authentication Policy with an XML mechanism chain. "
            "A deploy is required."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Name of the new policy",
            ),
            OperationParam(
                name="policy",
                type="str",
                required=True,
                default=None,
                description="XML configuration defining the authentication flow (mechanism chain)",
            ),
            OperationParam(
                name="uri",
                type="str",
                required=True,
                default=None,
                description='URI identifying the policy (e.g. "urn:ibm:security:authentication:asf:policy:password")',
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="Optional description",
            ),
            OperationParam(
                name="enabled",
                type="bool",
                required=False,
                default=True,
                description="Whether to enable the policy for use by the AAC runtime (default: True)",
            ),
        ],
        pyivia_call=_create_authn_policy,
        confirmation_message=(
            "This will create a new authentication policy. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="list_authn_policies",
        description=(
            "List all AAC Authentication Policies. "
            "Use get_authn_policy for the full XML definition."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_FILTER_PARAM],
        pyivia_call=_list_authn_policies,
    ),
    Operation(
        name="get_authn_policy",
        description="Get the full configuration including XML definition of a single AAC Authentication Policy.",
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="policy_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the authentication policy to retrieve",
            ),
        ],
        pyivia_call=_get_authn_policy,
    ),
    Operation(
        name="update_authn_policy",
        description="Update an existing AAC Authentication Policy. A deploy is required.",
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="policy_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the policy to update",
            ),
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description="New name for the policy",
            ),
            OperationParam(
                name="policy",
                type="str | None",
                required=False,
                default=None,
                description="New XML authentication flow definition",
            ),
            OperationParam(
                name="uri",
                type="str | None",
                required=False,
                default=None,
                description="New URI for the policy",
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="New description",
            ),
            OperationParam(
                name="enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Whether the policy is enabled. If omitted, the current value is kept",
            ),
        ],
        pyivia_call=_update_authn_policy,
        confirmation_message=(
            "This will update the authentication policy. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_authn_policy",
        description="Permanently delete an AAC Authentication Policy. This action cannot be undone.",
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="policy_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the policy to delete",
            ),
        ],
        pyivia_call=_delete_authn_policy,
        confirmation_message=(
            "This will permanently delete the authentication policy. "
            "This action cannot be undone. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="enable_disable_all_authn_policies",
        description=(
            "Enable or disable all AAC Authentication Policies at once. "
            "Applies to both the standard and Full JSON API policy endpoints. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Authentication",
        tags=["aac", "authn", "policy", "authentication", "enable", "disable", "bulk"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="enabled",
                type="bool",
                required=True,
                default=None,
                description="Set True to enable all policies, False to disable all policies",
            ),
        ],
        pyivia_call=_enable_disable_all_authn_policies,
        pending_changes=True,
        confirmation_message=(
            "This will enable or disable ALL authentication policies on the appliance. "
            "A deploy will be required. Do you want to proceed?"
        ),
    ),
    # ---- Access policies / sets / resources / obligations ----
    Operation(
        name="list_access_policies",
        description="List all configured AAC Access Policies. Optional sort and filter supported.",
        category="AAC / Access Control",
        tags=["aac", "access", "policy", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_access_policies,
    ),
    Operation(
        name="list_access_policy_sets",
        description="List all configured AAC Access Policy Sets. Optional sort and filter supported.",
        category="AAC / Access Control",
        tags=["aac", "access", "policy", "set", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_access_policy_sets,
    ),
    Operation(
        name="get_access_policy_set",
        description="Get the full configuration of a single AAC Access Policy Set by its ID.",
        category="AAC / Access Control",
        tags=["aac", "access", "policy", "set", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="set_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the access policy set to retrieve",
            ),
        ],
        pyivia_call=_get_access_policy_set,
    ),
    Operation(
        name="list_access_resources",
        description="List all AAC resources (policy attachment points). Optional sort and filter supported.",
        category="AAC / Access Control",
        tags=["aac", "access", "resource", "policy", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_access_resources,
    ),
    Operation(
        name="list_access_obligations",
        description="List all configured AAC obligations. Optional sort and filter supported.",
        category="AAC / Access Control",
        tags=["aac", "access", "obligation", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_access_obligations,
    ),
    # ---- API protection ----
    Operation(
        name="list_api_protection_clients",
        description="List all OAuth API protection clients. Optional sort, pagination, and filter supported.",
        category="AAC / API Protection",
        tags=["aac", "oauth", "api", "client", "protection", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_SORT_BY_PARAM, _COUNT_PARAM, _START_PARAM, _FILTER_PARAM],
        pyivia_call=_list_api_protection_clients,
    ),
    Operation(
        name="list_api_protection_definitions",
        description="List all OAuth/OIDC API protection definitions. Optional sort, pagination, and filter supported.",
        category="AAC / API Protection",
        tags=["aac", "oauth", "oidc", "api", "definition", "protection", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_SORT_BY_PARAM, _COUNT_PARAM, _START_PARAM, _FILTER_PARAM],
        pyivia_call=_list_api_protection_definitions,
    ),
    Operation(
        name="get_valid_grant_types",
        description="Get the list of OAuth grant types supported by the appliance (IVIA 9.0.4.0+).",
        category="AAC / API Protection",
        tags=["aac", "oauth", "grant", "type", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_valid_grant_types,
    ),
    Operation(
        name="create_api_protection_client",
        description=(
            "Register a new OAuth/OIDC API protection client. "
            "Each client must be associated with an existing API protection definition."
        ),
        category="AAC / API Protection",
        tags=["aac", "oauth", "oidc", "api", "client", "protection", "create", "register"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="A meaningful name to identify this API protection client",
            ),
            OperationParam(
                name="definition",
                type="str",
                required=True,
                default=None,
                description="The system-assigned ID of the API protection definition that owns this client",
            ),
            OperationParam(
                name="company_name",
                type="str",
                required=True,
                default=None,
                description="Name of the company associated with this client",
            ),
            OperationParam(
                name="redirect_uri",
                type="str | None",
                required=False,
                default=None,
                description="The redirect URI for this client (optional)",
            ),
            OperationParam(
                name="company_url",
                type="str | None",
                required=False,
                default=None,
                description="URL for the company associated with this client (optional)",
            ),
            OperationParam(
                name="contact_person",
                type="str | None",
                required=False,
                default=None,
                description="Name of the contact person for this client (optional)",
            ),
            OperationParam(
                name="contact_type",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Contact type: TECHNICAL, SUPPORT, ADMINISTRATIVE, BILLING, or OTHER (optional)"
                ),
            ),
            OperationParam(
                name="email",
                type="str | None",
                required=False,
                default=None,
                description="Email address of the contact person (optional)",
            ),
            OperationParam(
                name="phone",
                type="str | None",
                required=False,
                default=None,
                description="Phone number of the contact person, numeric only (optional)",
            ),
            OperationParam(
                name="other_info",
                type="str | None",
                required=False,
                default=None,
                description="Other information about the client contact (optional)",
            ),
            OperationParam(
                name="client_id",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "A unique OAuth client identifier. "
                    "If omitted, a random alphanumeric string is generated"
                ),
            ),
            OperationParam(
                name="client_secret",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Client secret string. If omitted, the client is treated as a public client"
                ),
            ),
            OperationParam(
                name="require_pkce_verification",
                type="bool | None",
                required=False,
                default=None,
                description="Whether this client must perform PKCE (RFC 7636) during authorization code flow (optional, default false)",
            ),
            OperationParam(
                name="encryption_db",
                type="str | None",
                required=False,
                default=None,
                description="SSL database containing the JWT encryption key (optional)",
            ),
            OperationParam(
                name="encryption_cert",
                type="str | None",
                required=False,
                default=None,
                description="Certificate label of the JWT encryption key (optional)",
            ),
            OperationParam(
                name="jwks_uri",
                type="str | None",
                required=False,
                default=None,
                description="URI of the client's published JWK set (optional)",
            ),
            OperationParam(
                name="introspect_with_secret",
                type="bool | None",
                required=False,
                default=None,
                description="Whether this client requires a client secret when introspecting (optional, default true)",
            ),
            OperationParam(
                name="exts",
                type="dict | None",
                required=False,
                default=None,
                description="Free-form JSON extension properties for dynamic client information (optional)",
            ),
        ],
        pyivia_call=_create_api_protection_client,
        confirmation_message=(
            "This will register a new API protection client '{name}' "
            "associated with definition ID '{definition}'. "
            "A pending change will be created that must be deployed."
        ),
        pending_changes=True,
    ),
    Operation(
        name="create_api_protection_definition",
        description=(
            "Create a new OAuth/OIDC API protection definition. "
            "Pre- and post-token generation mapping rules are automatically created with the definition."
        ),
        category="AAC / API Protection",
        tags=["aac", "oauth", "oidc", "api", "definition", "protection", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="A unique name for the API protection definition",
            ),
            OperationParam(
                name="grant_types",
                type="list",
                required=True,
                default=None,
                description=(
                    "List of supported grant types. "
                    "Valid values: AUTHORIZATION_CODE, RESOURCE_OWNER_PASSWORD_CREDENTIALS, "
                    "CLIENT_CREDENTIALS, IMPLICIT_GRANT, SAML_BEARER, JWT_BEARER, DEVICE"
                ),
            ),
            OperationParam(
                name="tcm_behavior",
                type="str",
                required=True,
                default=None,
                description=(
                    "Trusted Client Manager consent behavior: "
                    "ALWAYS_PROMPT, NEVER_PROMPT, or PROMPT_ONCE_AND_REMEMBER"
                ),
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="A description of the API protection definition (optional)",
            ),
            OperationParam(
                name="access_policy_id",
                type="int | None",
                required=False,
                default=None,
                description="The ID of the access policy assigned to this definition (optional)",
            ),
            OperationParam(
                name="access_token_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Access token validity in seconds (optional, default 3600)",
            ),
            OperationParam(
                name="access_token_length",
                type="int | None",
                required=False,
                default=None,
                description="Length in characters of an access token, max 500 (optional, default 20)",
            ),
            OperationParam(
                name="enforce_single_use_authorization_grant",
                type="bool | None",
                required=False,
                default=None,
                description="Revoke all grant tokens after an access token is validated (optional)",
            ),
            OperationParam(
                name="authorization_code_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Authorization code validity in seconds; required when grant_types includes AUTHORIZATION_CODE (optional, default 300)",
            ),
            OperationParam(
                name="authorization_code_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of an authorization code, max 500 (optional, default 30)",
            ),
            OperationParam(
                name="issue_refresh_token",
                type="bool | None",
                required=False,
                default=None,
                description="Issue a refresh token to the client (optional, default true)",
            ),
            OperationParam(
                name="refresh_token_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of a refresh token, max 500 (optional, default 40)",
            ),
            OperationParam(
                name="max_authorization_grant_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Maximum grant duration in seconds, 1–604800 (optional, default 604800)",
            ),
            OperationParam(
                name="enforce_single_access_token_per_grant",
                type="bool | None",
                required=False,
                default=None,
                description="Revoke previous access tokens when a new one is generated via refresh (optional)",
            ),
            OperationParam(
                name="enable_multiple_refresh_tokens_for_fault_tolerance",
                type="bool | None",
                required=False,
                default=None,
                description="Keep the old refresh token valid until the new one is delivered (optional, default false)",
            ),
            OperationParam(
                name="pin_policy_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Protect refresh tokens with a client-supplied PIN (optional)",
            ),
            OperationParam(
                name="pin_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of the PIN, 3–12 characters; applicable when pin_policy_enabled is true (optional, default 4)",
            ),
            OperationParam(
                name="token_char_set",
                type="str | None",
                required=False,
                default=None,
                description="Character set used to generate tokens, max 200 characters (optional, default alphanumeric)",
            ),
            OperationParam(
                name="oidc_enabled",
                type="bool",
                required=False,
                default=None,
                description="Enable OpenID Connect for this definition (optional, default false)",
            ),
            OperationParam(
                name="iss",
                type="str | None",
                required=False,
                default=None,
                description="OIDC issuer identifier URL (optional)",
            ),
            OperationParam(
                name="poc",
                type="str | None",
                required=False,
                default=None,
                description="OIDC Point of Contact URL (optional)",
            ),
            OperationParam(
                name="lifetime",
                type="int | None",
                required=False,
                default=None,
                description="OIDC id_token lifetime in seconds (optional)",
            ),
            OperationParam(
                name="alg",
                type="str | None",
                required=False,
                default=None,
                description="JWT signing algorithm, e.g. RS256, ES256 (optional)",
            ),
            OperationParam(
                name="db",
                type="str | None",
                required=False,
                default=None,
                description="SSL database containing the JWT signing key for RS/ES algorithms (optional)",
            ),
            OperationParam(
                name="cert",
                type="str | None",
                required=False,
                default=None,
                description="Certificate label of the JWT signing key for RS/ES algorithms (optional)",
            ),
            OperationParam(
                name="enc_enabled",
                type="bool",
                required=False,
                default=None,
                description="Enable JWT encryption for OIDC id_tokens (optional, default false)",
            ),
            OperationParam(
                name="enc_alg",
                type="str | None",
                required=False,
                default=None,
                description="Key agreement algorithm for JWT encryption (optional)",
            ),
            OperationParam(
                name="enc_enc",
                type="str | None",
                required=False,
                default=None,
                description="Content encryption algorithm for JWT encryption (optional)",
            ),
            OperationParam(
                name="attribute_sources",
                type="list | None",
                required=False,
                default=None,
                description="List of attribute source dicts with attributeName and attributeSourceId for id_token generation (optional)",
            ),
            OperationParam(
                name="hash_secrets",
                type="bool | None",
                required=False,
                default=None,
                description="One-way hash client secrets before storing; cannot be changed once set to true (optional)",
            ),
            OperationParam(
                name="max_active_secrets",
                type="int | None",
                required=False,
                default=None,
                description="Maximum number of active secrets per client, 1–10; only valid when hash_secrets is true (optional, default 2)",
            ),
            OperationParam(
                name="min_secret_len",
                type="int | None",
                required=False,
                default=None,
                description="Minimum number of characters required in a client secret; 0 means no minimum (optional)",
            ),
        ],
        pyivia_call=_create_api_protection_definition,
        confirmation_message=(
            "This will create a new API protection definition '{name}' "
            "with grant types {grant_types}. "
            "A pending change will be created that must be deployed."
        ),
        pending_changes=True,
    ),
    Operation(
        name="update_api_protection_definition",
        description=(
            "Update an existing OAuth/OIDC API protection definition. "
            "The current definition is read first and only the supplied parameters are changed; "
            "all other settings keep their current values. "
            "grant_types replaces the whole list, so to remove a grant type supply only the "
            "grant types to keep."
        ),
        category="AAC / API Protection",
        tags=["aac", "oauth", "oidc", "api", "definition", "protection", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="definition_id",
                type="str",
                required=True,
                default=None,
                description="The system-assigned ID of the API protection definition to update",
            ),
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "The name of the definition; it cannot be changed, so omit it or supply "
                    "the existing name (optional)"
                ),
            ),
            OperationParam(
                name="grant_types",
                type="list | None",
                required=False,
                default=None,
                description=(
                    "Complete list of supported grant types after the update; omit to keep the "
                    "current list. "
                    "Valid values: AUTHORIZATION_CODE, RESOURCE_OWNER_PASSWORD_CREDENTIALS, "
                    "CLIENT_CREDENTIALS, IMPLICIT_GRANT, SAML_BEARER, JWT_BEARER, DEVICE"
                ),
            ),
            OperationParam(
                name="tcm_behavior",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Trusted Client Manager consent behavior: "
                    "ALWAYS_PROMPT, NEVER_PROMPT, or PROMPT_ONCE_AND_REMEMBER (optional)"
                ),
            ),
            OperationParam(
                name="description",
                type="str | None",
                required=False,
                default=None,
                description="A description of the API protection definition (optional)",
            ),
            OperationParam(
                name="access_policy_id",
                type="int | None",
                required=False,
                default=None,
                description="The ID of the access policy assigned to this definition (optional)",
            ),
            OperationParam(
                name="access_token_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Access token validity in seconds (optional, default 3600)",
            ),
            OperationParam(
                name="access_token_length",
                type="int | None",
                required=False,
                default=None,
                description="Length in characters of an access token, max 500 (optional, default 20)",
            ),
            OperationParam(
                name="enforce_single_use_authorization_grant",
                type="bool | None",
                required=False,
                default=None,
                description="Revoke all grant tokens after an access token is validated (optional)",
            ),
            OperationParam(
                name="authorization_code_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Authorization code validity in seconds (optional, default 300)",
            ),
            OperationParam(
                name="authorization_code_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of an authorization code, max 500 (optional, default 30)",
            ),
            OperationParam(
                name="issue_refresh_token",
                type="bool | None",
                required=False,
                default=None,
                description="Issue a refresh token to the client (optional, default true)",
            ),
            OperationParam(
                name="refresh_token_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of a refresh token, max 500 (optional, default 40)",
            ),
            OperationParam(
                name="max_authorization_grant_lifetime",
                type="int | None",
                required=False,
                default=None,
                description="Maximum grant duration in seconds, 1–604800 (optional, default 604800)",
            ),
            OperationParam(
                name="enforce_single_access_token_per_grant",
                type="bool | None",
                required=False,
                default=None,
                description="Revoke previous access tokens when a new one is generated via refresh (optional)",
            ),
            OperationParam(
                name="enable_multiple_refresh_tokens_for_fault_tolerance",
                type="bool | None",
                required=False,
                default=None,
                description="Keep the old refresh token valid until the new one is delivered (optional, default false)",
            ),
            OperationParam(
                name="pin_policy_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Protect refresh tokens with a client-supplied PIN (optional)",
            ),
            OperationParam(
                name="pin_length",
                type="int | None",
                required=False,
                default=None,
                description="Length of the PIN, 3–12 characters (optional, default 4)",
            ),
            OperationParam(
                name="token_char_set",
                type="str | None",
                required=False,
                default=None,
                description="Character set for token generation, max 200 characters (optional)",
            ),
            OperationParam(
                name="oidc_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable OpenID Connect for this definition (optional)",
            ),
            OperationParam(
                name="iss",
                type="str | None",
                required=False,
                default=None,
                description="OIDC issuer identifier URL (optional)",
            ),
            OperationParam(
                name="poc",
                type="str | None",
                required=False,
                default=None,
                description="OIDC Point of Contact URL (optional)",
            ),
            OperationParam(
                name="lifetime",
                type="int | None",
                required=False,
                default=None,
                description="OIDC id_token lifetime in seconds (optional)",
            ),
            OperationParam(
                name="alg",
                type="str | None",
                required=False,
                default=None,
                description="JWT signing algorithm, e.g. RS256, ES256 (optional)",
            ),
            OperationParam(
                name="db",
                type="str | None",
                required=False,
                default=None,
                description="SSL database containing the JWT signing key for RS/ES algorithms (optional)",
            ),
            OperationParam(
                name="cert",
                type="str | None",
                required=False,
                default=None,
                description="Certificate label of the JWT signing key for RS/ES algorithms (optional)",
            ),
            OperationParam(
                name="enc_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable JWT encryption for OIDC id_tokens (optional)",
            ),
            OperationParam(
                name="enc_alg",
                type="str | None",
                required=False,
                default=None,
                description="Key agreement algorithm for JWT encryption (optional)",
            ),
            OperationParam(
                name="enc_enc",
                type="str | None",
                required=False,
                default=None,
                description="Content encryption algorithm for JWT encryption (optional)",
            ),
        ],
        pyivia_call=_update_api_protection_definition,
        confirmation_message=(
            "This will update API protection definition ID '{definition_id}'. "
            "A pending change will be created that must be deployed."
        ),
        pending_changes=True,
    ),
    # ---- Attributes / matchers ----
    Operation(
        name="list_attributes",
        description="List all context-based access (CBA) attributes. Optional sort, pagination, and filter supported.",
        category="AAC / Attributes",
        tags=["aac", "attribute", "cba", "context", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_SORT_BY_PARAM, _COUNT_PARAM, _START_PARAM, _FILTER_PARAM],
        pyivia_call=_list_attributes,
    ),
    Operation(
        name="get_attribute",
        description="Get the full configuration of a single CBA attribute by its system-assigned ID.",
        category="AAC / Attributes",
        tags=["aac", "attribute", "cba", "context", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="attribute_id",
                type="str",
                required=True,
                default=None,
                description="The system-assigned ID of the attribute to retrieve",
            ),
        ],
        pyivia_call=_get_attribute,
    ),
    Operation(
        name="list_attribute_matchers",
        description="List all attribute matchers defining how attribute values are compared during policy evaluation.",
        category="AAC / Attributes",
        tags=["aac", "attribute", "matcher", "comparison", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_attribute_matchers,
    ),
    # ---- FIDO2 ----
    Operation(
        name="list_fido2_relying_parties",
        description="List all configured FIDO2 relying parties on the appliance.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "webauthn", "relying-party", "passkey", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_fido2_relying_parties,
    ),
    Operation(
        name="get_fido2_relying_party",
        description="Get the full configuration of a specific FIDO2 relying party by its ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "webauthn", "relying-party", "passkey", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="id",
                type="str",
                required=True,
                default=None,
                description="The IVIA-assigned ID of the FIDO2 relying party to retrieve",
            ),
        ],
        pyivia_call=_get_fido2_relying_party,
    ),
    Operation(
        name="list_fido2_metadata",
        description="List all FIDO2 authenticator metadata documents stored on the appliance.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "metadata", "authenticator", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_fido2_metadata,
    ),
    Operation(
        name="get_fido2_metadata",
        description="Get the full content of a single FIDO2 authenticator metadata document by its ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "metadata", "authenticator", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="metadata_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 metadata document to retrieve",
            ),
        ],
        pyivia_call=_get_fido2_metadata,
    ),
    Operation(
        name="list_fido2_mediators",
        description="List all FIDO2 mediator JavaScript mapping rules configured on the appliance.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mediator", "javascript", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_fido2_mediators,
    ),
    Operation(
        name="get_fido2_mediator",
        description="Get the full content of a single FIDO2 mediator JavaScript mapping rule.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mediator", "javascript", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mediator_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 mediator to retrieve",
            ),
        ],
        pyivia_call=_get_fido2_mediator,
    ),
    Operation(
        name="list_fido2_metadata_services",
        description="List all FIDO2 Metadata Service (MDS) connections. Requires IVIA 10.0.5.0+.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mds", "metadata", "service", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_fido2_metadata_services,
    ),
    Operation(
        name="get_fido2_metadata_service",
        description="Get the full configuration of a specific FIDO2 MDS connection. Requires IVIA 10.0.5.0+.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mds", "metadata", "service", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mds_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 metadata service to retrieve",
            ),
        ],
        pyivia_call=_get_fido2_metadata_service,
    ),
    # ---- FIDO2 write operations ----
    Operation(
        name="create_fido2_relying_party",
        description="Create a new FIDO2 relying party configuration on the appliance.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "webauthn", "relying-party", "passkey", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Display name of the relying party",
            ),
            OperationParam(
                name="rp_id",
                type="str",
                required=True,
                default=None,
                description="Domain the relying party acts for (e.g. 'example.com')",
            ),
            OperationParam(
                name="origins",
                type="list",
                required=True,
                default=None,
                description="Allowed origin URIs (e.g. ['https://app.example.com'])",
            ),
            OperationParam(
                name="metadata_set",
                type="list | None",
                required=False,
                default=None,
                description="List of metadata document IDs to include",
            ),
            OperationParam(
                name="metadata_soft_fail",
                type="bool",
                required=False,
                default=True,
                description="If True, registration continues even when metadata cannot be found",
            ),
            OperationParam(
                name="mediator_mapping_rule_id",
                type="str | None",
                required=False,
                default=None,
                description="ID of the FIDO2 JavaScript mediator mapping rule",
            ),
            OperationParam(
                name="attestation_statement_types",
                type="list",
                required=True,
                default=None,
                description="Allowed attestation statement types",
            ),
            OperationParam(
                name="attestation_statement_formats",
                type="list",
                required=True,
                default=None,
                description="Allowed attestation statement formats",
            ),
            OperationParam(
                name="attestation_public_key_algorithms",
                type="list",
                required=True,
                default=None,
                description="Supported public-key algorithms (e.g. [-7] for ES256)",
            ),
            OperationParam(
                name="attestation_android_safetynet_max_age",
                type="int",
                required=True,
                default=None,
                description="Max age in seconds for android-safetynet attestation",
            ),
            OperationParam(
                name="attestation_android_safetynet_clock_skew",
                type="int",
                required=True,
                default=None,
                description="Allowed clock skew in seconds for android-safetynet attestation",
            ),
            OperationParam(
                name="attestation_android_safetynet_cts_match",
                type="bool | None",
                required=False,
                default=None,
                description="Enforce Android SafetyNet CTS Profile Match flag",
            ),
            OperationParam(
                name="relying_party_impersonation_group",
                type="str",
                required=True,
                default=None,
                description="Group that can perform FIDO flows on behalf of another user",
            ),
            OperationParam(
                name="compound_all_valid",
                type="bool | None",
                required=False,
                default=None,
                description="Require all statements in a compound attestation to be valid",
            ),
            OperationParam(
                name="timeout",
                type="int | None",
                required=False,
                default=None,
                description="Ceremony timeout in seconds (default 300)",
            ),
            OperationParam(
                name="metadata_services",
                type="list | None",
                required=False,
                default=None,
                description="List of MDS IDs to use as metadata providers",
            ),
        ],
        pyivia_call=_create_fido2_relying_party,
        pending_changes=True,
        confirmation_message=(
            "This will create a new FIDO2 relying party named '{name}' with rpId '{rp_id}'."
        ),
    ),
    Operation(
        name="update_fido2_relying_party",
        description="Update the configuration of an existing FIDO2 relying party.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "webauthn", "relying-party", "passkey", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="id",
                type="str",
                required=True,
                default=None,
                description="The IVIA-assigned ID of the relying party to update",
            ),
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description="Display name of the relying party; omit to keep the current value",
            ),
            OperationParam(
                name="rp_id",
                type="str | None",
                required=False,
                default=None,
                description="Domain for the relying party; omit to keep the current value",
            ),
            OperationParam(
                name="origins",
                type="list | None",
                required=False,
                default=None,
                description="Allowed origin URIs; omit to keep the current list",
            ),
            OperationParam(
                name="metadata_set",
                type="list | None",
                required=False,
                default=None,
                description="List of metadata document IDs to include",
            ),
            OperationParam(
                name="metadata_soft_fail",
                type="bool | None",
                required=False,
                default=None,
                description="If True, registration continues even when metadata cannot be found",
            ),
            OperationParam(
                name="mediator_mapping_rule_id",
                type="str | None",
                required=False,
                default=None,
                description="ID of the FIDO2 JavaScript mediator mapping rule",
            ),
            OperationParam(
                name="attestation_statement_types",
                type="list | None",
                required=False,
                default=None,
                description="Allowed attestation statement types; omit to keep the current list",
            ),
            OperationParam(
                name="attestation_statement_formats",
                type="list | None",
                required=False,
                default=None,
                description="Allowed attestation statement formats; omit to keep the current list",
            ),
            OperationParam(
                name="attestation_public_key_algorithms",
                type="list | None",
                required=False,
                default=None,
                description="Supported public-key algorithms; omit to keep the current list",
            ),
            OperationParam(
                name="attestation_android_safetynet_max_age",
                type="int | None",
                required=False,
                default=None,
                description=(
                    "Max age in seconds for android-safetynet attestation; "
                    "omit to keep the current value"
                ),
            ),
            OperationParam(
                name="attestation_android_safetynet_clock_skew",
                type="int | None",
                required=False,
                default=None,
                description=(
                    "Allowed clock skew in seconds for android-safetynet attestation; "
                    "omit to keep the current value"
                ),
            ),
            OperationParam(
                name="attestation_android_safetynet_cts_match",
                type="bool | None",
                required=False,
                default=None,
                description="Enforce Android SafetyNet CTS Profile Match flag",
            ),
            OperationParam(
                name="relying_party_impersonation_group",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Group that can perform FIDO flows on behalf of another user; "
                    "omit to keep the current value"
                ),
            ),
            OperationParam(
                name="compound_all_valid",
                type="bool | None",
                required=False,
                default=None,
                description="Require all statements in a compound attestation to be valid",
            ),
            OperationParam(
                name="timeout",
                type="int | None",
                required=False,
                default=None,
                description="Ceremony timeout in seconds",
            ),
            OperationParam(
                name="metadata_services",
                type="list | None",
                required=False,
                default=None,
                description="List of MDS IDs to use as metadata providers",
            ),
        ],
        pyivia_call=_update_fido2_relying_party,
        pending_changes=True,
        confirmation_message="This will update FIDO2 relying party with ID '{id}'.",
    ),
    Operation(
        name="delete_fido2_relying_party",
        description="Delete an existing FIDO2 relying party by its ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "webauthn", "relying-party", "passkey", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="id",
                type="str",
                required=True,
                default=None,
                description="The IVIA-assigned ID of the FIDO2 relying party to delete",
            ),
        ],
        pyivia_call=_delete_fido2_relying_party,
        pending_changes=True,
        confirmation_message=(
            "This will permanently delete FIDO2 relying party with ID '{id}'. "
            "All associated FIDO2 registrations will no longer be usable."
        ),
    ),
    Operation(
        name="delete_fido2_metadata",
        description="Delete an existing FIDO2 authenticator metadata document by its ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "metadata", "authenticator", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="metadata_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 metadata document to delete",
            ),
        ],
        pyivia_call=_delete_fido2_metadata,
        pending_changes=True,
        confirmation_message=(
            "This will permanently delete FIDO2 metadata document '{metadata_id}'."
        ),
    ),
    Operation(
        name="delete_fido2_mediator",
        description="Delete an existing FIDO2 mediator JavaScript mapping rule by its ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mediator", "javascript", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mediator_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 mediator mapping rule to delete",
            ),
        ],
        pyivia_call=_delete_fido2_mediator,
        pending_changes=True,
        confirmation_message=(
            "This will permanently delete FIDO2 mediator mapping rule '{mediator_id}'."
        ),
    ),
    Operation(
        name="create_fido2_metadata_service",
        description=(
            "Create a new FIDO2 Metadata Service (MDS) connection. Requires IVIA 10.0.5.0+."
        ),
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mds", "metadata", "service", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="url",
                type="str",
                required=True,
                default=None,
                description="URL of the metadata service including protocol (e.g. 'https://mds.fidoalliance.org')",
            ),
            OperationParam(
                name="retry_interval",
                type="int | None",
                required=False,
                default=None,
                description="Seconds to wait before retrying a failed metadata download (default 3600)",
            ),
            OperationParam(
                name="jws_truststore",
                type="str | None",
                required=False,
                default=None,
                description="Name of the JWS verification truststore",
            ),
            OperationParam(
                name="truststore",
                type="str | None",
                required=False,
                default=None,
                description="Name of the SSL truststore for HTTPS connections",
            ),
            OperationParam(
                name="mds_username",
                type="str | None",
                required=False,
                default=None,
                description="Basic authentication username for the metadata service",
            ),
            OperationParam(
                name="mds_password",
                type="str | None",
                required=False,
                default=None,
                description="Basic authentication password for the metadata service",
            ),
            OperationParam(
                name="keystore",
                type="str | None",
                required=False,
                default=None,
                description="Client keystore name for mutual TLS",
            ),
            OperationParam(
                name="certificate",
                type="str | None",
                required=False,
                default=None,
                description="Client certificate name",
            ),
            OperationParam(
                name="protocol",
                type="str | None",
                required=False,
                default=None,
                description="SSL/TLS protocol to use (TLS, TLSv1, TLSv1.1, TLSv1.2)",
            ),
            OperationParam(
                name="mds_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Request timeout in seconds (0 = no timeout)",
            ),
            OperationParam(
                name="proxy",
                type="str | None",
                required=False,
                default=None,
                description="URL of proxy server including protocol",
            ),
        ],
        pyivia_call=_create_fido2_metadata_service,
        pending_changes=True,
        confirmation_message=(
            "This will create a new FIDO2 Metadata Service connection to '{url}'. "
            "Requires IVIA 10.0.5.0+."
        ),
    ),
    Operation(
        name="update_fido2_metadata_service",
        description=(
            "Update an existing FIDO2 Metadata Service (MDS) connection. Requires IVIA 10.0.5.0+."
        ),
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mds", "metadata", "service", "update"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mds_id",
                type="str",
                required=True,
                default=None,
                description="The IVIA-assigned ID of the metadata service to update",
            ),
            OperationParam(
                name="url",
                type="str | None",
                required=False,
                default=None,
                description="New URL for the metadata service",
            ),
            OperationParam(
                name="retry_interval",
                type="int | None",
                required=False,
                default=None,
                description="Seconds to wait before retrying a failed metadata download",
            ),
            OperationParam(
                name="jws_truststore",
                type="str | None",
                required=False,
                default=None,
                description="Name of the JWS verification truststore",
            ),
            OperationParam(
                name="truststore",
                type="str | None",
                required=False,
                default=None,
                description="Name of the SSL truststore",
            ),
            OperationParam(
                name="mds_username",
                type="str | None",
                required=False,
                default=None,
                description="Basic authentication username",
            ),
            OperationParam(
                name="mds_password",
                type="str | None",
                required=False,
                default=None,
                description="Basic authentication password",
            ),
            OperationParam(
                name="keystore",
                type="str | None",
                required=False,
                default=None,
                description="Client keystore name for mutual TLS",
            ),
            OperationParam(
                name="certificate",
                type="str | None",
                required=False,
                default=None,
                description="Client certificate name",
            ),
            OperationParam(
                name="protocol",
                type="str | None",
                required=False,
                default=None,
                description="SSL/TLS protocol to use",
            ),
            OperationParam(
                name="mds_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Request timeout in seconds",
            ),
            OperationParam(
                name="proxy",
                type="str | None",
                required=False,
                default=None,
                description="URL of proxy server including protocol",
            ),
        ],
        pyivia_call=_update_fido2_metadata_service,
        pending_changes=True,
        confirmation_message=(
            "This will update FIDO2 Metadata Service '{mds_id}'. Settings that are not supplied "
            "keep their current values. Requires IVIA 10.0.5.0+."
        ),
    ),
    Operation(
        name="delete_fido2_metadata_service",
        description=(
            "Delete an existing FIDO2 Metadata Service (MDS) connection. Requires IVIA 10.0.5.0+."
        ),
        category="AAC / FIDO2",
        tags=["aac", "fido2", "mds", "metadata", "service", "delete"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="mds_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the FIDO2 metadata service to delete",
            ),
        ],
        pyivia_call=_delete_fido2_metadata_service,
        pending_changes=True,
        confirmation_message=(
            "This will permanently delete FIDO2 Metadata Service '{mds_id}'. "
            "Requires IVIA 10.0.5.0+."
        ),
    ),
    Operation(
        name="list_fido2_registrations",
        description=(
            "List FIDO2 authenticator registrations. "
            "Optionally filter by username or credential ID."
        ),
        category="AAC / FIDO2",
        tags=["aac", "fido2", "registration", "credential", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="fido2_username",
                type="str | None",
                required=False,
                default=None,
                description="Filter by end-user username (optional)",
            ),
            OperationParam(
                name="credential_id",
                type="str | None",
                required=False,
                default=None,
                description="Filter by credential ID (optional)",
            ),
        ],
        pyivia_call=_list_fido2_registrations,
    ),
    Operation(
        name="get_fido2_registration",
        description="Get the details of a single FIDO2 authenticator registration by credential ID.",
        category="AAC / FIDO2",
        tags=["aac", "fido2", "registration", "credential", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="credential_id",
                type="str",
                required=True,
                default=None,
                description="The unique credential ID of the FIDO2 registration",
            ),
        ],
        pyivia_call=_get_fido2_registration,
    ),
    # ---- PIPs ----
    Operation(
        name="list_pips",
        description=(
            "List all Policy Information Points (PIPs). "
            "PIPs retrieve attribute values from external sources for access control decisions."
        ),
        category="AAC / PIPs",
        tags=["aac", "pip", "policy", "information", "point", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + _SORT_AND_FILTER_PARAMS,
        pyivia_call=_list_pips,
    ),
    Operation(
        name="get_pip",
        description="Get the full configuration of a single Policy Information Point (PIP) by its ID.",
        category="AAC / PIPs",
        tags=["aac", "pip", "policy", "information", "point", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="pip_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the PIP to retrieve",
            ),
        ],
        pyivia_call=_get_pip,
    ),
    # ---- Push notification ----
    Operation(
        name="list_push_notification_providers",
        description="List all push notification service providers configured on the appliance. Requires IVIA 9.0.2.1+.",
        category="AAC / Push Notifications",
        tags=["aac", "push", "notification", "provider", "mmfa", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_push_notification_providers,
    ),
    Operation(
        name="get_push_notification_provider",
        description="Get the configuration of a single push notification provider. Requires IVIA 9.0.2.1+.",
        category="AAC / Push Notifications",
        tags=["aac", "push", "notification", "provider", "mmfa", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="pnr_id",
                type="str",
                required=True,
                default=None,
                description="The unique identifier of the push notification provider",
            ),
        ],
        pyivia_call=_get_push_notification_provider,
    ),
    # ---- Risk profiles ----
    Operation(
        name="list_risk_profiles",
        description="List all risk profiles defining attribute weights for Risk Based Access scoring.",
        category="AAC / Risk",
        tags=["aac", "risk", "profile", "rba", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_risk_profiles,
    ),
    Operation(
        name="get_risk_profile",
        description="Get the full configuration of a single risk profile including attribute weights.",
        category="AAC / Risk",
        tags=["aac", "risk", "profile", "rba", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="profile_id",
                type="str",
                required=True,
                default=None,
                description="The ID of the risk profile to retrieve",
            ),
        ],
        pyivia_call=_get_risk_profile,
    ),
    # ---- SCIM ----
    Operation(
        name="get_scim_config",
        description="Get the SCIM configuration profile including schema mappings for all configured schemas.",
        category="AAC / SCIM",
        tags=["aac", "scim", "identity", "provisioning", "configuration"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_scim_config,
    ),
    Operation(
        name="get_scim_schema",
        description="Get the SCIM attribute mapping configuration for a named schema.",
        category="AAC / SCIM",
        tags=["aac", "scim", "schema", "identity", "provisioning"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="schema_name",
                type="str",
                required=True,
                default=None,
                description='The name/URI of the SCIM schema (e.g. "urn:ietf:params:scim:schemas:core:2.0:User")',
            ),
        ],
        pyivia_call=_get_scim_schema,
    ),
    Operation(
        name="get_scim_general_config",
        description="Get the general SCIM settings including admin group and header authentication settings.",
        category="AAC / SCIM",
        tags=["aac", "scim", "general", "configuration"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_scim_general_config,
    ),
    # ---- Server connections ----
    Operation(
        name="list_all_server_connections",
        description="List every server connection configured on the appliance regardless of type.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "ldap", "smtp", "jdbc", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_all_server_connections,
    ),
    Operation(
        name="list_jdbc_server_connections",
        description="List all JDBC database server connections configured on the appliance.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "jdbc", "database", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_jdbc_server_connections,
    ),
    Operation(
        name="list_web_service_server_connections",
        description="List all Web Service (REST/SOAP) server connections configured on the appliance.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "web-service", "rest", "soap", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_web_service_server_connections,
    ),
    Operation(
        name="list_ldap_server_connections",
        description="List all LDAP server connections configured on the appliance.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "ldap", "directory", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_ldap_server_connections,
    ),
    Operation(
        name="list_smtp_server_connections",
        description="List all SMTP email server connections configured on the appliance.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "smtp", "email", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_smtp_server_connections,
    ),
    Operation(
        name="list_ci_server_connections",
        description="List all Cloud Identity (CI) server connections configured on the appliance.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "cloud-identity", "ci", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_ci_server_connections,
    ),
    Operation(
        name="list_runtime_server_connections",
        description="List all IVIA Runtime server connections. Requires IVIA 9.0.5.0+.",
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "runtime", "ivia", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_runtime_server_connections,
    ),
    Operation(
        name="create_ldap_server_connection",
        description=(
            "Create a new LDAP server connection on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "ldap", "directory", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the LDAP server connection.",
            ),
            OperationParam(
                name="connection_host_name",
                type="str",
                required=True,
                default=None,
                description="Hostname of the LDAP server.",
            ),
            OperationParam(
                name="connection_host_port",
                type="int | None",
                required=False,
                default=None,
                description="Port the LDAP server listens on (e.g. 389 or 636).",
            ),
            OperationParam(
                name="connection_bind_dn",
                type="str",
                required=False,
                default=None,
                description="Distinguished name to bind for admin operations.",
            ),
            OperationParam(
                name="connection_bind_pwd",
                type="str",
                required=False,
                default=None,
                description="Password for the bind DN.",
            ),
            OperationParam(
                name="connection_ssl",
                type="bool | None",
                required=False,
                default=None,
                description="Enable SSL/TLS encryption on connections.",
            ),
            OperationParam(
                name="connection_ssl_truststore",
                type="str",
                required=False,
                default=None,
                description="SSL keystore database to use when ssl=True.",
            ),
            OperationParam(
                name="connection_ssl_auth_key",
                type="str",
                required=False,
                default=None,
                description="Client certificate label for mutual TLS.",
            ),
            OperationParam(
                name="connect_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Connection timeout in seconds.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_ldap_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new LDAP server connection named '{name}' pointing to "
            "'{connection_host_name}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_smtp_server_connection",
        description=(
            "Create a new SMTP email server connection on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "smtp", "email", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the SMTP server connection.",
            ),
            OperationParam(
                name="connection_host_name",
                type="str",
                required=True,
                default=None,
                description="Hostname of the SMTP server.",
            ),
            OperationParam(
                name="connection_host_port",
                type="int | None",
                required=False,
                default=None,
                description="Port the SMTP server listens on (e.g. 25 or 587).",
            ),
            OperationParam(
                name="connection_ssl",
                type="bool | None",
                required=False,
                default=None,
                description="Enable SSL/TLS encryption on connections.",
            ),
            OperationParam(
                name="connection_user",
                type="str",
                required=False,
                default=None,
                description="Username to authenticate to the SMTP server.",
            ),
            OperationParam(
                name="connection_password",
                type="str",
                required=False,
                default=None,
                description="Password to authenticate to the SMTP server.",
            ),
            OperationParam(
                name="connect_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Connection timeout in seconds.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_smtp_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new SMTP server connection named '{name}' pointing to "
            "'{connection_host_name}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_ci_server_connection",
        description=(
            "Create a new IBM Verify (Cloud Identity) server connection on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "cloud-identity", "ci", "ibm-verify", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the IBM Verify server connection.",
            ),
            OperationParam(
                name="connection_host_name",
                type="str",
                required=True,
                default=None,
                description="Hostname of the IBM Verify tenant (e.g. tenant.verify.ibm.com).",
            ),
            OperationParam(
                name="connection_client_id",
                type="str",
                required=True,
                default=None,
                description="OIDC client ID used to authenticate to IBM Verify.",
            ),
            OperationParam(
                name="connection_client_secret",
                type="str",
                required=True,
                default=None,
                description="OIDC client secret used to authenticate to IBM Verify.",
            ),
            OperationParam(
                name="connection_ssl_truststore",
                type="str",
                required=False,
                default=None,
                description="SSL keystore database to use for TLS verification.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_ci_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new IBM Verify server connection named '{name}' pointing to "
            "'{connection_host_name}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_web_service_server_connection",
        description=(
            "Create a new Web Service (REST/SOAP) server connection on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "web-service", "rest", "soap", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the Web Service server connection.",
            ),
            OperationParam(
                name="connection_url",
                type="str",
                required=True,
                default=None,
                description="Full URL of the web service endpoint.",
            ),
            OperationParam(
                name="connection_ssl",
                type="bool | None",
                required=False,
                default=None,
                description="Enable SSL/TLS encryption on connections.",
            ),
            OperationParam(
                name="connection_user",
                type="str",
                required=False,
                default=None,
                description="Username to authenticate to the web service.",
            ),
            OperationParam(
                name="connection_password",
                type="str",
                required=False,
                default=None,
                description="Password to authenticate to the web service.",
            ),
            OperationParam(
                name="connection_ssl_truststore",
                type="str",
                required=False,
                default=None,
                description="SSL keystore database to use when ssl=True.",
            ),
            OperationParam(
                name="connection_ssl_auth_key",
                type="str",
                required=False,
                default=None,
                description="Client certificate label for mutual TLS.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_web_service_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new Web Service server connection named '{name}' pointing to "
            "'{connection_url}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_jdbc_server_connection",
        description=(
            "Create a new JDBC database server connection on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "jdbc", "database", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the JDBC server connection.",
            ),
            OperationParam(
                name="database_type",
                type="str",
                required=True,
                default=None,
                description="Database type: db2, oracle, postgresql, mssql, or soliddb.",
            ),
            OperationParam(
                name="connection_host_name",
                type="str",
                required=True,
                default=None,
                description="Hostname of the database server.",
            ),
            OperationParam(
                name="connection_user",
                type="str",
                required=True,
                default=None,
                description="Username to authenticate to the database.",
            ),
            OperationParam(
                name="connection_password",
                type="str",
                required=True,
                default=None,
                description="Password to authenticate to the database.",
            ),
            OperationParam(
                name="connection_port",
                type="int | None",
                required=False,
                default=None,
                description="Port the database listens on.",
            ),
            OperationParam(
                name="connection_database_name",
                type="str",
                required=False,
                default=None,
                description="Name of the database to connect to.",
            ),
            OperationParam(
                name="connection_jndi",
                type="str",
                required=False,
                default=None,
                description="Internal JNDI ID used to reference this connection.",
            ),
            OperationParam(
                name="connection_ssl",
                type="bool | None",
                required=False,
                default=None,
                description="Enable SSL/TLS encryption on connections.",
            ),
            OperationParam(
                name="connection_service_name",
                type="str",
                required=False,
                default=None,
                description="Oracle service name (Oracle databases only).",
            ),
            OperationParam(
                name="connection_type",
                type="str",
                required=False,
                default=None,
                description="Oracle JDBC driver type (Oracle databases only).",
            ),
            OperationParam(
                name="connection_max_pool_size",
                type="int | None",
                required=False,
                default=None,
                description="Maximum number of pooled connections (0 = unlimited).",
            ),
            OperationParam(
                name="connection_min_pool_size",
                type="int | None",
                required=False,
                default=None,
                description="Minimum number of pooled connections to maintain.",
            ),
            OperationParam(
                name="connection_connection_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Seconds before a connection request times out.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_jdbc_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new JDBC {database_type} server connection named '{name}' "
            "pointing to '{connection_host_name}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_runtime_server_connection",
        description=(
            "Create a new IVIA Runtime server connection on the appliance. "
            "Requires IVIA 9.0.5.0+. A deploy is required for the change to take effect."
        ),
        category="AAC / Server Connections",
        tags=["aac", "server", "connection", "runtime", "ivia", "create"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the IVIA Runtime server connection.",
            ),
            OperationParam(
                name="connection_bind_dn",
                type="str",
                required=True,
                default=None,
                description="Distinguished name to bind to the runtime server.",
            ),
            OperationParam(
                name="connection_bind_pwd",
                type="str",
                required=True,
                default=None,
                description="Password for the bind DN.",
            ),
            OperationParam(
                name="connection_ssl",
                type="bool | None",
                required=False,
                default=None,
                description="Enable SSL/TLS encryption on connections.",
            ),
            OperationParam(
                name="connection_ssl_truststore",
                type="str",
                required=False,
                default=None,
                description="SSL keystore database to use when ssl=True.",
            ),
            OperationParam(
                name="connection_ssl_auth_key",
                type="str",
                required=False,
                default=None,
                description="Client certificate label for mutual TLS.",
            ),
            OperationParam(
                name="connect_timeout",
                type="int | None",
                required=False,
                default=None,
                description="Connection timeout in seconds.",
            ),
            OperationParam(
                name="description",
                type="str",
                required=False,
                default=None,
                description="Optional description for this connection.",
            ),
            OperationParam(
                name="locked",
                type="bool | None",
                required=False,
                default=None,
                description="Set True to prevent accidental deletion.",
            ),
        ],
        pyivia_call=_create_runtime_server_connection,
        pending_changes=True,
        confirmation_message=(
            "This will create a new IVIA Runtime server connection named '{name}' with bind DN "
            "'{connection_bind_dn}'. A deploy will be required. Do you want to proceed?"
        ),
    ),
    # ---- Template files ----
    Operation(
        name="get_template_files_directory",
        description="List the file and sub-directory contents of a template files directory path.",
        category="AAC / Template Files",
        tags=["aac", "template", "file", "directory", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=True,
                default=None,
                description='Path to the template directory (e.g. "welcome" or "authsvc/authenticator")',
            ),
            OperationParam(
                name="recursive",
                type="bool | None",
                required=False,
                default=None,
                description="Set to True to recursively list sub-directories (optional)",
            ),
        ],
        pyivia_call=_get_template_files_directory,
    ),
    Operation(
        name="get_template_file",
        description="Get the full content of a specific template file by its directory path and file name.",
        category="AAC / Template Files",
        tags=["aac", "template", "file", "get", "content"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=True,
                default=None,
                description='Directory path containing the file (e.g. "welcome" or "authsvc/authenticator/totp")',
            ),
            OperationParam(
                name="file_name",
                type="str",
                required=True,
                default=None,
                description='Name of the file to retrieve (e.g. "login.html")',
            ),
        ],
        pyivia_call=_get_template_file,
    ),
]
