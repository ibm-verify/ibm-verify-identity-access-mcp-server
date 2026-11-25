"""
AAC / Advanced Access Control operation descriptors.
"""

from __future__ import annotations

from typing import Any

from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    _FILTER_PARAM,
    _RULE_ID_PARAM,
    FactoryProtocol,
    Operation,
    OperationParam,
    _StaticResult,
)

__all__ = ["OPERATIONS"]


# ---------------------------------------------------------------------------
# pyivia_call wrappers — mapping rules
# ---------------------------------------------------------------------------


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
    return factory.get_access_control().mapping_rules.get_rule(rule_id=rule_id)


def _update_mapping_rule(
    factory: FactoryProtocol, rule_id: str = "", content: str = "", **_kwargs: Any
) -> Any:
    return factory.get_access_control().mapping_rules.update_rule(rule_id, content=content)


def _delete_mapping_rule(factory: FactoryProtocol, rule_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_access_control().mapping_rules.delete_rule(rule_id=rule_id)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = [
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
]
