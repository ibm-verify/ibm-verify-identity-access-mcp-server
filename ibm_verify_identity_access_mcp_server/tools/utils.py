"""
Shared utility functions for ibm-verify-identity-access-mcp-server tool modules.
"""

import os
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from fastmcp import Context

_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_REMOTE_FORBIDDEN_CHARS = frozenset("?#")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_within(base_dir: str, candidate: str) -> bool:
    """Return True if ``candidate`` is ``base_dir`` or below it.

    Uses ``normcase`` so the comparison is case-insensitive where the platform is,
    and ``commonpath`` so a root ``base_dir`` and sibling prefixes are handled.
    """
    base = os.path.normcase(base_dir)
    cand = os.path.normcase(candidate)
    try:
        return os.path.commonpath([base, cand]) == base
    except ValueError:  # e.g. different drives on Windows
        return False


def validate_path_segment(value: str, param_name: str) -> str:
    """Validate a caller-supplied value that is inserted as one segment of a request URL path.

    pyivia builds endpoints by string formatting, and ``requests`` normalises ``..``
    segments, so an unchecked value such as ``../other`` could address a different
    resource. The value is never URL-decoded; it is validated exactly as received.

    Args:
        value: Caller-supplied identifier (e.g. a snapshot id, uuid, keystore name or label).
        param_name: Parameter name used in the error message.

    Returns:
        ``value`` unchanged.

    Raises:
        ValueError: If the value is empty, is ``.`` or ``..``, or contains a path
            separator (``/`` or ``\\``), ``?``, ``#``, a control character or a
            percent-encoded sequence.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{param_name} must not be empty.")
    if _has_control_chars(value):
        raise ValueError(f"{param_name} must not contain control characters.")
    if any(ch in _REMOTE_FORBIDDEN_CHARS or ch in "/\\" for ch in value):
        raise ValueError(f"{param_name} must not contain '/', '\\', '?' or '#'.")
    if unquote(value) != value:
        raise ValueError(f"{param_name} must not contain percent-encoded sequences.")
    if value in (".", ".."):
        raise ValueError(f"{param_name} must not be '.' or '..'.")
    return value


def validate_remote_path(file_path: str, param_name: str = "file_path") -> str:
    """Validate and normalise an appliance-relative path (e.g. under ``/isam/downloads/``).

    The input is never URL-decoded. It is validated exactly as received, so decoding
    cannot introduce new characters (``?``, ``#``, CR/LF or ``../``).

    Args:
        file_path: Caller-supplied path of a file on the appliance.
        param_name: Parameter name used in error messages.

    Returns:
        The normalised path: no leading slash, backslashes converted to ``/``, and
        empty and ``.`` segments removed.

    Raises:
        ValueError: If the path is empty, contains percent-encoded sequences, control
            characters, ``?`` or ``#``, ends with a separator (a directory listing),
            or contains a ``..`` segment.
    """
    if not file_path or not file_path.strip():
        raise ValueError(f"{param_name} must not be empty.")
    if unquote(file_path) != file_path:
        raise ValueError(f"{param_name} must not contain percent-encoded sequences.")
    if _has_control_chars(file_path) or any(ch in _REMOTE_FORBIDDEN_CHARS for ch in file_path):
        raise ValueError(f"{param_name} must not contain control characters, '?' or '#'.")
    if file_path.endswith(("/", "\\")):
        raise ValueError(
            f"{param_name} must refer to a file, not a directory. "
            "Use get_file_downloads_directory to list a directory."
        )

    segments = [seg for seg in file_path.replace("\\", "/").split("/") if seg not in ("", ".")]
    if not segments:
        raise ValueError(f"{param_name} must not be empty.")
    if ".." in segments:
        raise ValueError(f"{param_name} must not contain '..' path traversal segments.")
    return "/".join(segments)


def validate_local_path(local_path: str, base_dir: str, *, must_exist: bool = False) -> Path:
    """Resolve ``local_path`` to a real path inside ``base_dir``.

    Symlinks are followed before the containment check, so a link that points outside
    ``base_dir`` is rejected, while a link that stays inside it is allowed.

    Args:
        local_path: Caller-supplied relative path.
        base_dir: The configured local file directory (already resolved with
            ``os.path.realpath``).
        must_exist: When True, the target must be an existing regular file (read).
            When False, it need not exist but must not be a directory (write).

    Returns:
        The resolved absolute path. Callers must use this value, not ``local_path``.

    Raises:
        ValueError: If the path is empty, absolute, contains control characters,
            escapes ``base_dir``, refers to ``base_dir`` itself, or fails the
            existence/type check selected by ``must_exist``. On Windows, drive
            letters, alternate streams, reserved device names and names ending in a
            dot or space are also rejected.
    """
    if not local_path or not local_path.strip():
        raise ValueError("local_path must not be empty.")
    if _has_control_chars(local_path):
        raise ValueError("local_path must not contain control characters.")
    if os.path.isabs(local_path) or local_path.startswith(("/", "\\")) or Path(local_path).anchor:
        raise ValueError("local_path must be a relative path.")

    if os.name == "nt":
        for part in local_path.replace("\\", "/").split("/"):
            if part in ("", ".", ".."):
                continue
            if ":" in part:
                raise ValueError("local_path must not contain ':'.")
            if part != part.rstrip(" ."):
                raise ValueError("local_path components must not end with a dot or a space.")
            if part.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_RESERVED_NAMES:
                raise ValueError("local_path must not contain a reserved device name.")

    resolved = os.path.realpath(os.path.join(base_dir, local_path))

    if not _is_within(base_dir, resolved):
        raise ValueError("local_path would escape the permitted local file directory.")
    if os.path.normcase(resolved) == os.path.normcase(base_dir):
        raise ValueError("local_path must point to a file, not the local file directory itself.")
    if must_exist:
        if not os.path.isfile(resolved):
            raise ValueError("local_path does not point to an existing file.")
    elif os.path.isdir(resolved):
        raise ValueError("local_path must point to a file, not a directory.")

    return Path(resolved)


def write_local_file(dest: Path, data: bytes, base_dir: str) -> None:
    """Atomically write ``data`` to ``dest``, which must lie inside ``base_dir``.

    ``dest`` should come from :func:`validate_local_path`. Containment is re-checked
    here after parent directories are created. The data is written to an owner-only
    (0600) temporary file in the destination directory and moved into place with
    ``os.replace``, which replaces a symlink at ``dest`` rather than following it.
    No partial file is left behind on failure.

    Args:
        dest: Resolved destination path.
        data: File content.
        base_dir: The configured local file directory.

    Raises:
        ValueError: If the destination escapes ``base_dir``, is a directory, or the
            write fails. The message never includes the path.
    """
    tmp_name: str | None = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        parent = os.path.realpath(dest.parent)
        if not _is_within(base_dir, parent):
            raise ValueError("Destination would escape the permitted local file directory.")
        final = os.path.join(parent, dest.name)
        if os.path.isdir(final):
            raise ValueError("local_path must point to a file, not a directory.")

        fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".ivia-", suffix=".tmp")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, final)
        tmp_name = None
    except OSError as exc:
        raise ValueError(f"Failed to write local file: {exc.strerror or 'I/O error'}.") from exc
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


async def elicit_confirmation(ctx: Context, message: str) -> bool:
    """
    Prompt the user for confirmation via MCP elicitation.

    Sends a confirmation prompt to the MCP client and waits for the user's
    response. Returns True when the user accepts *and* confirms, False for
    any other action (decline, dismiss, or explicit "no").

    Args:
        ctx: The FastMCP tool context used to send the elicitation request.
        message: The confirmation question to present to the user.

    Returns:
        True if the user accepted and confirmed the prompt, False otherwise.
    """
    # FastMCP accepts primitive response types at runtime, but its current
    # ``Context.elicit`` annotation only permits ``None``.
    result = await ctx.elicit(
        message,
        response_type=bool,  # type: ignore[arg-type]
        response_title="Confirm",
    )
    return result.action == "accept" and result.data is True


def build_response(message: str, success: bool = True, pending_changes: bool = False) -> str:
    """
    Build a standardised tool response string.

    Args:
        message: The human-readable result or error detail.
        success: True when the operation succeeded; False for errors.
        pending_changes: True when the operation left uncommitted changes on
            the appliance that must be deployed before they take effect.

    Returns:
        A formatted response string ready to return to the MCP client.
    """
    if success:
        response = f"Success: {message}"
        if pending_changes:
            response += "\nThere are pending changes that must be deployed to take effect."
    else:
        response = f"Error: {message}"
    return response


def keep_existing_value(value: Any, existing: Any) -> Any:
    """Return the caller-supplied value, or the existing one when it was not supplied.

    Intended for read-modify-write operations: ``None`` means "not supplied", so
    ``existing`` (the value read back from the appliance) is preserved.

    Args:
        value: The value supplied by the caller, or ``None`` if omitted.
        existing: The current value on the appliance.

    Returns:
        ``existing`` when ``value`` is ``None``, otherwise ``value``.
    """
    return existing if value is None else value
