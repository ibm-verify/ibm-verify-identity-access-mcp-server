"""
System operation descriptors.
"""

from __future__ import annotations

from typing import Any

from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    FactoryProtocol,
    Operation,
    OperationParam,
    _StaticResult,
)

__all__ = ["OPERATIONS"]

_KDB_ID_PARAM = OperationParam(
    name="kdb_id",
    type="str",
    required=True,
    default=None,
    description="Name of the SSL certificate database",
)
_LABEL_PARAM = OperationParam(
    name="label",
    type="str | None",
    required=False,
    default=None,
    description="Optional certificate label",
)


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
# Certificates
# ---------------------------------------------------------------------------


def _list_ssl_databases(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.list_databases()


def _get_ssl_database(factory: FactoryProtocol, kdb_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.get_database(kdb_id)


def _get_ssl_personal_cert(
    factory: FactoryProtocol, kdb_id: str = "", label: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_system_settings().ssl_certificates.get_personal(kdb_id, label=label)


def _list_ssl_personal_certs(factory: FactoryProtocol, kdb_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.get_personal(kdb_id)


def _import_ssl_personal_cert(
    factory: FactoryProtocol,
    kdb_id: str = "",
    local_path: str = "",
    pkcs12_password: str | None = None,
    label: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Import a personal certificate (PKCS#12) from a local file into an SSL keystore.

    ``local_path`` is validated to reside within the server's working directory
    before any I/O is performed.
    """
    import os
    from pathlib import Path

    cwd = Path(os.getcwd()).resolve()
    src = (cwd / local_path).resolve()

    if not str(src).startswith(str(cwd) + os.sep) and src != cwd:
        raise ValueError(
            f"Refusing to read: local_path '{local_path}' would escape the server's "
            "working directory. Only paths within the current working directory are allowed."
        )
    if not src.is_file():
        raise ValueError(f"local_path '{local_path}' does not point to an existing file.")

    return factory.get_system_settings().ssl_certificates.import_personal(
        kdb_id, str(src), password=pkcs12_password, label=label
    )


# ---------------------------------------------------------------------------
# File Downloads
# ---------------------------------------------------------------------------


def _get_file_downloads_directory(
    factory: FactoryProtocol, path: str = "", recursive: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_system_settings().file_downloads.get_directory(path, recursive=recursive)


def _download_file(
    factory: FactoryProtocol,
    file_path: str = "",
    local_path: str = "",
    **_kwargs: Any,
) -> Any:
    """Download a file from the appliance to a local path.

    Both ``file_path`` (the appliance-side path under ``/isam/downloads/``) and
    ``local_path`` (the destination on the local filesystem) are validated
    against path traversal before any I/O is performed.  All writes are
    restricted to the server's current working directory.
    """
    import os
    from pathlib import Path

    # --- Sanitise the appliance-side path ----------------------------------------
    # Strip any leading slashes so Path construction is relative, then resolve
    # ``..`` components against a virtual root to detect traversal attempts.
    clean_remote = file_path.lstrip("/")
    if not clean_remote:
        raise ValueError("file_path must not be empty.")
    # Reject any component that navigates upward.
    if ".." in Path(clean_remote).parts:
        raise ValueError(
            f"Refusing to download: file_path '{file_path}' contains path traversal sequences."
        )

    # --- Sanitise the local destination path -------------------------------------
    cwd = Path(os.getcwd()).resolve()
    dest = (cwd / local_path).resolve()
    # Ensure the resolved destination is inside the working directory.
    if not str(dest).startswith(str(cwd) + os.sep) and dest != cwd:
        raise ValueError(
            f"Refusing to write: local_path '{local_path}' would escape the server's "
            "working directory. Only paths within the current working directory are allowed."
        )

    # --- Perform the download ----------------------------------------------------
    resp = factory.get_system_settings().file_downloads.get(clean_remote)
    if not resp.success:
        return resp

    # Write the response body to the local destination.
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = resp.data
    if isinstance(data, str):
        data = data.encode()
    dest.write_bytes(data)

    return _StaticResult(f"File downloaded successfully to '{dest}'.")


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
    Operation(
        name="list_ssl_databases",
        description="List all SSL certificate databases (keystores) configured on the appliance.",
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "keystore", "kdb", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_ssl_databases,
    ),
    Operation(
        name="get_ssl_database",
        description="Get details of a specific SSL certificate database (keystore) by name.",
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "keystore", "kdb", "get", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_KDB_ID_PARAM],
        pyivia_call=_get_ssl_database,
    ),
    Operation(
        name="get_ssl_personal_cert",
        description=(
            "Get personal certificate(s) from an SSL keystore. "
            "If label is provided, returns that certificate only; otherwise lists all."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "personal", "kdb", "get", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_KDB_ID_PARAM, _LABEL_PARAM],
        pyivia_call=_get_ssl_personal_cert,
    ),
    Operation(
        name="get_file_downloads_directory",
        description="List the contents of a File Downloads directory on the appliance.",
        category="System / Configuration",
        tags=["file", "download", "directory", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=False,
                default="",
                description='Path to the directory to list (e.g. "ssl" or leave empty for root)',
            ),
            OperationParam(
                name="recursive",
                type="str | None",
                required=False,
                default=None,
                description='Return sub-directory contents — "yes" or "no" (optional)',
            ),
        ],
        pyivia_call=_get_file_downloads_directory,
    ),
    Operation(
        name="download_file",
        description=(
            "Download a file from the appliance's /isam/downloads/ tree to a local path on the "
            "MCP server host. Requires --enable-local-file-operations. "
            "local_path must be a relative path; absolute paths and path traversal sequences "
            "are rejected to prevent writes outside the server's working directory."
        ),
        category="System / Configuration",
        tags=["file", "download", "local", "isam", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="file_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Path to the file on the appliance under /isam/downloads/ "
                    '(e.g. "snapshots/mybackup.snapshot" or "ssl/server.crt"). '
                    "Must not contain path traversal sequences (..)."
                ),
            ),
            OperationParam(
                name="local_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative destination path on the MCP server host where the file will be saved "
                    '(e.g. "downloads/mybackup.snapshot"). '
                    "Must be a relative path within the server's working directory. "
                    "Parent directories are created automatically if they do not exist."
                ),
            ),
        ],
        pyivia_call=_download_file,
        requires_local_file_ops=True,
    ),
    Operation(
        name="list_ssl_personal_certs",
        description=(
            "List all personal certificates in an SSL keystore. "
            "Returns names and details for all personal (private key + certificate) entries."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "personal", "kdb", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_KDB_ID_PARAM],
        pyivia_call=_list_ssl_personal_certs,
    ),
    Operation(
        name="import_ssl_personal_cert",
        description=(
            "Import a personal certificate (PKCS#12 format, containing private key and certificate) "
            "from a local file into an SSL keystore. Requires --enable-local-file-operations."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "personal", "pkcs12", "import", "kdb", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            _KDB_ID_PARAM,
            OperationParam(
                name="local_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative path to the PKCS#12 certificate file on the MCP server host "
                    '(e.g. "certs/server.p12"). Must be within the server\'s working directory.'
                ),
            ),
            OperationParam(
                name="pkcs12_password",
                type="str | None",
                required=False,
                default=None,
                description="Password to unlock the PKCS#12 file (optional).",
            ),
            OperationParam(
                name="label",
                type="str | None",
                required=False,
                default=None,
                description="Label to assign to the certificate in the keystore (optional).",
            ),
        ],
        pyivia_call=_import_ssl_personal_cert,
        confirmation_message=(
            "This will import the personal certificate from '{local_path}' into keystore '{kdb_id}'."
        ),
        requires_local_file_ops=True,
    ),
]
