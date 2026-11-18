"""
System operation descriptors.
"""

from __future__ import annotations

import os
from typing import Any

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    FactoryProtocol,
    Operation,
    OperationParam,
    _StaticResult,
)
from ibm_verify_identity_access_mcp_server.tools.utils import (
    validate_local_path,
    validate_remote_path,
    write_local_file,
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


def _local_file_dir() -> str:
    """Return the configured local file directory or raise ``ValueError`` if unset."""
    base_dir = _config.get_local_file_dir()
    if base_dir is None:
        raise ValueError("Local file operations are not enabled.")
    return base_dir


def _import_ssl_personal_cert(
    factory: FactoryProtocol,
    kdb_id: str = "",
    local_path: str = "",
    pkcs12_password: str | None = None,
    label: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Import a personal certificate (PKCS#12) from a local file into an SSL keystore.

    ``local_path`` is validated to be an existing file inside the configured local
    file directory before it is handed to pyivia.
    """
    src = validate_local_path(local_path, _local_file_dir(), must_exist=True)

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
    # Validate both paths before contacting the appliance so nothing is fetched
    # for an invalid destination.
    remote = validate_remote_path(file_path)
    base_dir = _local_file_dir()
    dest = validate_local_path(local_path, base_dir)

    resp = factory.get_system_settings().file_downloads.get(remote)
    if not resp.success:
        return resp

    data = resp.data
    if isinstance(data, str):
        data = data.encode()
    elif isinstance(data, bytearray):
        data = bytes(data)
    elif not isinstance(data, bytes):
        raise ValueError(
            f"Unexpected response from the appliance: expected file content but received "
            f"{type(data).__name__}."
        )

    write_local_file(dest, data, base_dir)

    return _StaticResult(
        f"File downloaded successfully to '{os.path.relpath(dest, base_dir)}' "
        "in the local file directory."
    )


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
            "MCP server host. Requires --enable-local-file-operations <directory>. "
            "local_path must be a relative path inside that directory; absolute paths and path "
            "traversal sequences are rejected. Any existing file at local_path is overwritten."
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
                    "Path to a file on the appliance under /isam/downloads/ "
                    '(e.g. "snapshots/mybackup.snapshot" or "ssl/server.crt"). '
                    "Must not end with a slash (use get_file_downloads_directory to list "
                    "directories) and must not contain '..', percent-encoded sequences, "
                    "'?' or '#'."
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
                    "Must be a relative path within the configured local file directory. "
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
            "from a local file into an SSL keystore. "
            "Requires --enable-local-file-operations <directory>."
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
                    '(e.g. "certs/server.p12"). Must be within the configured local file '
                    "directory."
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
