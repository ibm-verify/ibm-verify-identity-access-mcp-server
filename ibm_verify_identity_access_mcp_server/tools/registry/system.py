"""
System operation descriptors.
"""

from __future__ import annotations

from typing import Any

from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    FactoryProtocol,
    Operation,
    _StaticResult,
)

__all__ = ["OPERATIONS"]


# ---------------------------------------------------------------------------
# pyivia_call wrappers — system status
# ---------------------------------------------------------------------------


def _lmi_status(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().restartshutdown.get_lmi_status()


def _runtime_status(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().restartshutdown.get_runtime_status()


def _ivia_version(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    # factory.get_version() returns a plain scalar, not a pyivia response object.
    # _StaticResult wraps it so ivia_execute can call resp.success / resp.data uniformly.
    version = factory.get_version()
    return _StaticResult(f"IVIA Version: {version}" if version else "Version unavailable")


def _is_docker(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    # factory.is_docker() returns a plain bool, not a pyivia response object.
    # _StaticResult wraps it so ivia_execute can call resp.success / resp.data uniformly.
    result = factory.is_docker()
    msg = "Docker container" if result else "Physical/Virtual appliance (not containerized)"
    return _StaticResult(f"Deployment Type: {msg}")


# ---------------------------------------------------------------------------
# Pending changes
# ---------------------------------------------------------------------------


def _get_pending_changes(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().configuration.get_pending_changes()


def _deploy_pending_changes(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().configuration.deploy_pending_changes()


def _revert_pending_changes(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().configuration.revert_pending_changes()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = [
    # ---- Status ----
    Operation(
        name="lmi_status",
        description="Get the current operational status of the Local Management Interface (LMI).",
        category="System / Status",
        tags=["lmi", "status", "health", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_lmi_status,
    ),
    Operation(
        name="runtime_status",
        description=(
            "Get the operational status of the AAC/Federation Runtime component "
            "(not WebSEAL — use web_runtime_status for that)."
        ),
        category="System / Status",
        tags=["runtime", "status", "aac", "federation", "health"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_runtime_status,
    ),
    Operation(
        name="ivia_version",
        description="Get the firmware version and build information of the IVIA appliance.",
        category="System / Status",
        tags=["version", "firmware", "build", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_ivia_version,
    ),
    Operation(
        name="is_docker",
        description="Check whether the IVIA appliance is running in a Docker container.",
        category="System / Status",
        tags=["docker", "container", "deployment", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_is_docker,
    ),
    # ---- Pending changes ----
    Operation(
        name="get_pending_changes",
        description="List all staged configuration changes awaiting deployment.",
        category="System / Pending Changes",
        tags=["pending", "changes", "deploy", "list", "configuration"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_pending_changes,
    ),
    Operation(
        name="deploy_pending_changes",
        description=(
            "Deploy all pending configuration changes to the appliance. "
            "May trigger an LMI or runtime restart."
        ),
        category="System / Pending Changes",
        tags=["deploy", "pending", "changes", "commit", "configuration"],
        read_only=False,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_deploy_pending_changes,
        confirmation_message=(
            "This will deploy all pending configuration changes to the appliance. "
            "Depending on the changes, this may trigger an LMI restart or runtime restart. "
            "Do you want to proceed?"
        ),
    ),
    Operation(
        name="revert_pending_changes",
        description=(
            "Discard all pending configuration changes, restoring the appliance "
            "to its last deployed state."
        ),
        category="System / Pending Changes",
        tags=["revert", "pending", "changes", "discard", "rollback", "configuration"],
        read_only=False,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_revert_pending_changes,
        confirmation_message=(
            "This will permanently discard all pending configuration changes. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
]
