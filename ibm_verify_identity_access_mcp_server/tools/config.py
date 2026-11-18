"""
Shared server configuration for the IVIA MCP tools.

Holds the ``_modifications_enabled`` flag that controls whether
state-modifying operations are permitted, the ``_skip_confirmation`` flag
that bypasses MCP elicitation for state-modifying operations, the
``_local_file_dir`` setting (the sole directory local file operations may read
from or write to; ``None`` disables them), and the optional bound-appliance
credentials that allow the server to be pre-bound to a specific IVIA
appliance at startup.

Both ``discovery.py`` and ``execute.py`` import from here so ``server.py``
only needs to call the setters once at startup.
"""

from __future__ import annotations

_modifications_enabled: bool = False
_skip_confirmation: bool = False
_local_file_dir: str | None = None

_bound_host: str = ""
_bound_username: str = ""
_bound_password: str = ""


def set_modifications_enabled(enabled: bool) -> None:
    """Set whether state-modifying operations are exposed and executable.

    Args:
        enabled: ``True`` to allow state-modifying operations; ``False``
            (default) for read-only mode.
    """
    global _modifications_enabled
    _modifications_enabled = enabled


def is_modifications_enabled() -> bool:
    """Return the current value of the modifications-enabled flag.

    Returns:
        ``True`` if state-modifying operations are permitted.
    """
    return _modifications_enabled


def set_skip_confirmation(skip: bool) -> None:
    """Set whether MCP elicitation is skipped for state-modifying operations.

    When ``True``, ``ivia_execute`` proceeds without prompting the user for
    confirmation, which is useful in automated pipelines where interactive
    elicitation is not possible.

    Args:
        skip: ``True`` to bypass confirmation prompts; ``False`` (default)
            to require explicit user confirmation.
    """
    global _skip_confirmation
    _skip_confirmation = skip


def is_skip_confirmation() -> bool:
    """Return the current value of the skip-confirmation flag.

    Returns:
        ``True`` if confirmation elicitation is disabled.
    """
    return _skip_confirmation


def set_bound_appliance(host: str, username: str, password: str) -> None:
    """Store bound-appliance credentials so every ivia_execute call uses them.

    When a non-empty *host* is provided the server enters bound mode and
    ``ivia_execute`` no longer requires per-call ``host``/``username``/
    ``password`` arguments.

    Args:
        host: Hostname or IP address of the IVIA appliance.
        username: Admin username (typically ``"admin"``).
        password: Admin password.
    """
    global _bound_host, _bound_username, _bound_password
    _bound_host = host
    _bound_username = username
    _bound_password = password


def get_bound_appliance() -> tuple[str, str, str] | None:
    """Return the bound-appliance credentials, or ``None`` when not bound.

    Returns:
        ``(host, username, password)`` when the server is in bound mode,
        ``None`` otherwise.
    """
    if _bound_host:
        return (_bound_host, _bound_username, _bound_password)
    return None


def is_bound_mode() -> bool:
    """Return ``True`` when the server is pre-bound to a specific appliance.

    Returns:
        ``True`` if a bound host has been configured via
        :func:`set_bound_appliance`.
    """
    return bool(_bound_host)


def set_local_file_dir(path: str | None) -> None:
    """Set the directory that local file operations may read from and write to.

    When a directory is set, operations such as downloading a file from the
    appliance to the local filesystem are allowed. All local file access is
    restricted to this directory.

    Args:
        path: The already-resolved (real) absolute path of the directory, or
            ``None`` (default) to disable local file operations.
    """
    global _local_file_dir
    _local_file_dir = path


def get_local_file_dir() -> str | None:
    """Return the configured local file directory.

    Returns:
        The directory path, or ``None`` when local file operations are disabled.
    """
    return _local_file_dir


def is_local_file_ops_enabled() -> bool:
    """Return whether local filesystem operations are permitted.

    Returns:
        ``True`` if a local file directory has been configured.
    """
    return _local_file_dir is not None
