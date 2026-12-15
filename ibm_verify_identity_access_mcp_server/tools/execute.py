"""
Execute tool for the IVIA MCP server.

Provides the ivia_execute MCP tool, which runs any registered IVIA operation
by name using the operation registry and pyivia.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pyivia
from fastmcp import Context, FastMCP

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.registry import get_operation
from ibm_verify_identity_access_mcp_server.tools.registry._models import Operation
from ibm_verify_identity_access_mcp_server.tools.utils import build_response, elicit_confirmation

logger = logging.getLogger(__name__)

mcp: FastMCP = FastMCP("execute")

# ---------------------------------------------------------------------------
# Bound-mode docstring — replaces the function's default docstring at startup
# when the server is pre-bound to a specific appliance.
# ---------------------------------------------------------------------------

_EXECUTE_DOCSTRING_BOUND = """\
Execute any IVIA operation by name.

Looks up the operation in the registry, validates the supplied parameters,
prompts for confirmation on state-modifying operations, then calls the
pyivia API and returns a standardised result.

The server is running in bound mode: the target IVIA appliance, username,
and password are pre-configured at startup. Do NOT supply host, username,
or password — they will be ignored.

In read-only mode, any attempt to execute a state-modifying operation
returns an error explaining that the server must be restarted with
--enable-environment-modifications.

## Confirmation for state-modifying operations

Operations tagged [modifies state] require confirmation before executing.
When this tool is called for such an operation, a confirmation prompt is
sent via MCP elicitation. IMPORTANT: this prompt MUST be shown to and
answered by the human user — do NOT answer it yourself as the agent.
Wait for the user's explicit yes/no response before the tool proceeds.

When the server is started with --skip-confirmation, this elicitation step
is bypassed and operations execute immediately without user confirmation.

Args:
    ctx: FastMCP tool context (injected automatically, not a user parameter).
    operation_name: The stable snake_case operation name, e.g.
        "lmi_status", "deploy_pending_changes", "list_mapping_rules".
        Use ivia_discover() or ivia_list_categories() to find operation names.
    params: Additional operation-specific parameters as a JSON object,
        e.g. {"rule_id": "1", "content": "..."}.
        Use ivia_get_operation_details(operation_name) to see available
        parameters for an operation.

Returns:
    Operation result, an error message, or "Operation cancelled by user."
    if the user declines the confirmation prompt.
"""


_TRUE_STRINGS = frozenset({"true", "yes", "1"})
_FALSE_STRINGS = frozenset({"false", "no", "0"})


def _coerce_value(base_type: str, value: Any) -> Any:
    """Coerce *value* to the declared *base_type* or raise ``ValueError``.

    Only conversions that are unambiguous are accepted: ``"true"``/``"false"``
    strings for ``bool``, integral numbers or digit strings for ``int``, integers
    for ``str`` (identifiers are often sent as numbers) and JSON text for
    ``list``/``dict``. ``bool`` is never accepted where ``int`` or ``str`` is declared.
    Unknown base types are passed through unchanged.
    """
    if base_type == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in _TRUE_STRINGS:
                return True
            if lowered in _FALSE_STRINGS:
                return False
        raise ValueError("expected a boolean (true or false)")

    if base_type == "int":
        if isinstance(value, bool):
            raise ValueError("expected an integer")
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                pass
        raise ValueError("expected an integer")

    if base_type == "str":
        if isinstance(value, str):
            return value
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        raise ValueError("expected a string")

    if base_type in ("list", "dict"):
        expected = list if base_type == "list" else dict
        if isinstance(value, expected):
            return value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                parsed = None
            if isinstance(parsed, expected):
                return parsed
        article = "a JSON array" if base_type == "list" else "a JSON object"
        raise ValueError(f"expected {article}")

    return value


def _coerce_params(op: Operation, params: dict[str, Any]) -> dict[str, Any]:
    """Validate and coerce *params* against the operation's declared parameter types.

    Parameters that are not declared by the operation are passed through unchanged.
    A ``None`` value is treated as "not supplied": it is dropped so the wrapper's own
    default applies.

    Raises:
        ValueError: If a supplied value cannot be converted to its declared type. The
            message names the parameter and the expected type, never the value.
    """
    declared = {p.name: p for p in op.parameters}
    coerced: dict[str, Any] = {}
    for name, value in params.items():
        param = declared.get(name)
        if value is None:
            continue
        if param is None:
            coerced[name] = value
            continue
        base_type = next(
            (t.strip() for t in param.type.split("|") if t.strip() != "None"), param.type
        )
        try:
            coerced[name] = _coerce_value(base_type, value)
        except ValueError as e:
            raise ValueError(
                f'Invalid value for parameter "{name}": {e}, got {type(value).__name__}.'
            ) from None
    return coerced


def set_bound_mode_docstring() -> None:
    """Overwrite ivia_execute's docstring for bound-appliance mode.

    Called once from ``server.py:main()`` when the server is pre-bound to a
    specific appliance, so that LLM tool inspection gives accurate guidance.
    """
    ivia_execute.__doc__ = _EXECUTE_DOCSTRING_BOUND


# ---------------------------------------------------------------------------
# Execute tool
# ---------------------------------------------------------------------------


@mcp.tool()
async def ivia_execute(
    ctx: Context,
    operation_name: str,
    host: str = "",
    username: str = "admin",
    password: str = "",
    params: dict[str, Any] | None = None,
) -> str:
    """Execute any IVIA operation by name.

    Looks up the operation in the registry, validates the supplied parameters,
    prompts for confirmation on state-modifying operations, then calls the
    pyivia API and returns a standardised result.

    In read-only mode, any attempt to execute a state-modifying operation
    returns an error explaining that the server must be restarted with
    --enable-environment-modifications.

    ## Confirmation for state-modifying operations

    Operations tagged [modifies state] require confirmation before executing.
    When this tool is called for such an operation, a confirmation prompt is
    sent via MCP elicitation. IMPORTANT: this prompt MUST be shown to and
    answered by the human user — do NOT answer it yourself as the agent.
    Wait for the user's explicit yes/no response before the tool proceeds.

    Args:
        ctx: FastMCP tool context (injected automatically, not a user parameter).
        operation_name: The stable snake_case operation name, e.g.
            "lmi_status", "deploy_pending_changes", "list_mapping_rules".
            Use ivia_discover() or ivia_list_categories() to find operation names.
        host: Hostname or IP address of the IVIA appliance.
        username: Admin username for authentication (default: "admin").
        password: Admin password for authentication.
        params: Additional operation-specific parameters as a JSON object,
            e.g. {"rule_id": "1", "content": "..."}.
            Use ivia_get_operation_details(operation_name) to see available
            parameters for an operation.

    Returns:
        Operation result, an error message, or "Operation cancelled by user."
        if the user declines the confirmation prompt.
    """
    if params is None:
        params = {}

    # 1. Look up the operation
    op = get_operation(operation_name)
    if op is None:
        return build_response(
            f'Operation "{operation_name}" not found in registry. '
            "Use ivia_discover() to search for operations by keyword, or "
            "ivia_list_categories() to browse all available categories.",
            success=False,
        )

    # 2. Read-only mode gate — check before validation so we never attempt
    #    parameter validation or confirmation for a forbidden operation.
    if not _config.is_modifications_enabled() and not op.read_only:
        return build_response(
            f'Operation "{operation_name}" modifies appliance state and the server '
            "is running in read-only mode. "
            "Restart the server with --enable-environment-modifications to enable "
            "state-modifying operations.",
            success=False,
        )

    # 2b. Local-file-operations gate — block filesystem operations unless the
    #     server was started with --enable-local-file-operations <directory>.
    if op.requires_local_file_ops and not _config.is_local_file_ops_enabled():
        return build_response(
            f'Operation "{operation_name}" requires local filesystem access and the server '
            "is running without local file operations enabled. "
            "Restart the server with --enable-local-file-operations <directory> to allow "
            "operations that read from or write to that directory on the local filesystem.",
            success=False,
        )

    # 2c. Resolve credentials — use the bound appliance when in bound mode.
    bound = _config.get_bound_appliance()
    if bound:
        if host:
            return build_response(
                f"The supplied host {host!r} was ignored: this MCP server is "
                "pre-configured to target a specific appliance and does not "
                "accept per-call host, username, or password arguments. "
                "Retry the operation without specifying host, username, or password.",
                success=False,
            )
        host, username, password = bound

    # 3a. Validate and coerce parameter types against the declared schema so a wrapper
    #     never relies on the truthiness of a mistyped value (e.g. the string "false").
    try:
        params = _coerce_params(op, params)
    except ValueError as e:
        return build_response(
            f'{e} Operation "{operation_name}". Use ivia_get_operation_details("'
            + operation_name
            + '") to see the full parameter schema.',
            success=False,
        )

    # 3b. Validate required parameters. Authentication parameters are top-level;
    #     operation-specific parameters are supplied through ``params``.
    all_params = {**params, "host": host, "username": username, "password": password}

    missing: list[str] = []
    for p in op.parameters:
        # username is optional (required=False on _USERNAME_PARAM) — no special-case needed
        if p.required:
            value = all_params.get(p.name)
            # Treat empty string as missing for required params
            if value is None or value == "":
                missing.append(p.name)

    if missing:
        return build_response(
            f'Missing required parameter(s) for operation "{operation_name}": '
            + ", ".join(missing)
            + '. Use ivia_get_operation_details("'
            + operation_name
            + '") to see the full parameter schema.',
            success=False,
        )

    # 4. Confirmation for state-modifying operations.
    if not op.read_only and not _config.is_skip_confirmation():
        # Interpolate the confirmation message with the resolved params so the
        # user sees real values (e.g. the RP name) rather than literal {tokens}.
        raw_msg = op.confirmation_message or (
            f'This will execute "{operation_name}" on appliance {host!r}, '
            "which modifies appliance state and cannot be undone automatically. "
            "Do you want to proceed?"
        )
        # Declared parameters the caller did not supply are shown as "(not supplied)" so a
        # message can reference optional parameters.
        fmt_params = {
            **{p.name: "(not supplied)" for p in op.parameters if p.name not in all_params},
            **all_params,
        }
        try:
            confirm_msg = raw_msg.format(**fmt_params)
        except (KeyError, ValueError):
            confirm_msg = raw_msg
        confirmed = await elicit_confirmation(ctx, confirm_msg)
        if not confirmed:
            return "Operation cancelled by user."

    # 5. For static operations (op.static=True), pass factory=None; otherwise
    #    construct a pyivia.Factory from the supplied credentials. Wrapper
    #    functions absorb any unexpected parameters through ``**_kwargs``.
    try:
        if op.static:
            # Static operations receive factory=None
            resp = op.pyivia_call(None, **params)  # type: ignore[misc]
        else:
            factory = pyivia.Factory(f"https://{host}", username, password)  # type: ignore[attr-defined]
            resp = op.pyivia_call(factory, **params)  # type: ignore[misc]

        if resp.success:
            # Prefer JSON representation; fall back to raw data string.
            # For create operations (HTTP 201) the body is typically empty but
            # the new resource ID is carried in resp.id_from_location — surface it.
            data = resp.json if resp.json is not None else resp.data
            if isinstance(data, (dict, list)):
                data = json.dumps(data, indent=2)
            resource_id = getattr(resp, "id_from_location", None)
            if resource_id and not data:
                data = f"Created successfully. New resource ID: {resource_id}"
            elif resource_id:
                data = f"{data}\nNew resource ID: {resource_id}"
            return build_response(str(data), pending_changes=op.pending_changes)
        else:
            return build_response(
                f"Operation failed: status_code={resp.status_code}, data={resp.data}",
                success=False,
            )

    except ValueError as e:
        # Wrappers raise ValueError for rejected input (e.g. an unsafe path). That is an
        # expected outcome, so log it quietly; the traceback is available at DEBUG level.
        logger.warning("Operation %s rejected: %s", operation_name, e)
        logger.debug("Traceback for rejected operation %s", operation_name, exc_info=True)
        return build_response(f"Operation failed: {e}", success=False)

    except Exception as e:
        logger.exception("Unexpected error in ivia_execute for operation %s", operation_name)
        return build_response(f"Operation failed: {e}", success=False)
