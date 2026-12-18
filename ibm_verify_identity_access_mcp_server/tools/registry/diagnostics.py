"""
Logging & Diagnostics operation descriptors.

Covers application log management (get, clear, delete), runtime tracing,
and remote syslog forwarding policy management.
The ``list_runtime_tracing_specs`` operation is static — it requires no
appliance connection and returns a hard-coded list.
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
from ibm_verify_identity_access_mcp_server.tools.utils import (
    keep_existing_value,
    validate_path_segment,
    validate_remote_path,
)

__all__ = ["OPERATIONS"]

# ---------------------------------------------------------------------------
# Static trace spec list
# ---------------------------------------------------------------------------
_RUNTIME_TRACE_SPECS: list[dict] = [
    {"spec": "com.ibm.sec.authz.*", "description": "IBM Security authorization framework"},
    {
        "spec": "com.ibm.tscc.rtss.*",
        "description": "Real-time security services (RTSS) session management",
    },
    {
        "spec": "com.tivoli.am.fim.*",
        "description": "Federated Identity Manager (FIM) — top-level catch-all",
    },
    {
        "spec": "com.tivoli.am.fim.authsvc.*",
        "description": "Authentication service framework (policy step execution)",
    },
    {"spec": "com.tivoli.am.fim.fido.*", "description": "FIDO / WebAuthn authenticator flows"},
    {"spec": "com.tivoli.am.fim.mmfa.*", "description": "Multi-factor authentication (MMFA) flows"},
    {"spec": "com.tivoli.am.fim.oauth20.*", "description": "OAuth 2.0 authorization server"},
    {
        "spec": "com.tivoli.am.fim.otp.*",
        "description": "One-time password (OTP) generation and validation",
    },
    {
        "spec": "com.tivoli.am.fim.saml20.*",
        "description": "SAML 2.0 federation (SSO, SLO, artifact resolution)",
    },
    {
        "spec": "com.tivoli.am.fim.trustserver.sts.utilities.*",
        "description": "STS utilities — generic trace including mapping rule output",
    },
    {
        "spec": "com.tivoli.am.fim.trustserver.sts.modules.*",
        "description": "STS token module processing (validate, map, issue chains)",
    },
    {"spec": "com.tivoli.am.fim.u2f.*", "description": "FIDO U2F (Universal 2nd Factor) flows"},
    {"spec": "com.tivoli.am.fim.oidc.*", "description": "OpenID Connect (OIDC) provider"},
    {
        "spec": "com.ibm.ws.security.openidconnect.*",
        "description": "Liberty OpenID Connect security layer",
    },
    {"spec": "com.tivoli.am.rba.*", "description": "Risk-based access (RBA) — top-level catch-all"},
    {"spec": "com.tivoli.am.rba.fingerprinting.*", "description": "RBA device fingerprinting"},
    {
        "spec": "com.tivoli.am.rba.pip.*",
        "description": "RBA policy information point (PIP) attribute collection",
    },
    {
        "spec": "com.ibm.security.access.ciclient.*",
        "description": "Cloud Identity (CI) client integration",
    },
    {
        "spec": "com.ibm.security.access.httpclient.*",
        "description": "Outbound HTTP client used by mapping rules and modules",
    },
    {
        "spec": "com.ibm.security.access.pushnotification.*",
        "description": "Push-notification delivery (MMFA verify requests)",
    },
    {"spec": "com.ibm.isam.scim.*", "description": "SCIM 2.0 identity provisioning endpoint"},
]


# ---------------------------------------------------------------------------
# pyivia_call wrappers
# ---------------------------------------------------------------------------


def _get_application_log(
    factory: FactoryProtocol, path: str = "", length: int = 50, start: int = 1, **_kwargs: Any
) -> Any:
    diag = factory.get_analysis_diagnostics()
    return diag.application_log.get_application_log(
        validate_remote_path(path, "path"), length=length, start=start
    )


def _clear_application_log(factory: FactoryProtocol, path: str = "", **_kwargs: Any) -> Any:
    diag = factory.get_analysis_diagnostics()
    return diag.application_log.clear_application_logs([validate_remote_path(path, "path")])


def _delete_application_log(factory: FactoryProtocol, path: str = "", **_kwargs: Any) -> Any:
    diag = factory.get_analysis_diagnostics()
    return diag.application_log.delete_application_logs([validate_remote_path(path, "path")])


def _list_remote_syslog(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    diag = factory.get_analysis_diagnostics()
    return diag.remote_syslog.list()


def _add_remote_syslog_server(
    factory: FactoryProtocol,
    server: str = "",
    port: int | None = None,
    debug: bool | None = None,
    protocol: str = "",
    format: str = "",  # noqa: A002 - matches the operation parameter name
    keyfile: str = "",
    ca_certificate: str = "",
    client_certificate: str = "",
    permitted_peers: str = "",
    sources: list | None = None,
    **_kwargs: Any,
) -> Any:
    diag = factory.get_analysis_diagnostics()
    return diag.remote_syslog.add_server(
        server=server or None,
        port=port,
        debug=debug,
        protocol=protocol or None,
        format=format or None,
        keyfile=keyfile or None,
        ca_certificate=ca_certificate or None,
        client_certificate=client_certificate or None,
        permitted_peers=permitted_peers or None,
        sources=sources or [],
    )


def _update_remote_syslog_policy(
    factory: FactoryProtocol,
    uuid: str = "",
    server: str | None = None,
    port: int | None = None,
    debug: bool | None = None,
    protocol: str | None = None,
    format: str | None = None,  # noqa: A002 - matches the operation parameter name
    keyfile: str | None = None,
    ca_certificate: str | None = None,
    client_certificate: str | None = None,
    permitted_peers: str | None = None,
    sources: list | None = None,
    **_kwargs: Any,
) -> Any:
    """Update a remote syslog forwarding policy, preserving every setting not supplied.

    The appliance replaces the whole policy on PUT, so omitted settings (including the
    log sources) are read from the current policy.

    Raises:
        ValueError: If the identifier is unsafe or the appliance returns an unexpected payload.
    """
    valid_uuid = validate_path_segment(uuid, "uuid")
    remote_syslog = factory.get_analysis_diagnostics().remote_syslog
    current = remote_syslog.get_policy(valid_uuid)
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError(f"Unexpected response when reading remote syslog policy '{valid_uuid}'.")

    return remote_syslog.update_policy(
        uuid=valid_uuid,
        server=keep_existing_value(server, current.json.get("server")),
        port=keep_existing_value(port, current.json.get("port")),
        debug=keep_existing_value(debug, current.json.get("debug")),
        protocol=keep_existing_value(protocol, current.json.get("protocol")),
        format=keep_existing_value(format, current.json.get("format")),
        keyfile=keep_existing_value(keyfile, current.json.get("keyfile")),
        ca_certificate=keep_existing_value(ca_certificate, current.json.get("ca_certificate")),
        client_certificate=keep_existing_value(
            client_certificate, current.json.get("client_certificate")
        ),
        permitted_peers=keep_existing_value(permitted_peers, current.json.get("permitted_peers")),
        sources=keep_existing_value(sources, current.json.get("sources")) or [],
    )


def _set_runtime_tracing(
    factory: FactoryProtocol, trace_specification: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_access_control().runtime_parameters.update_trace(trace_specification or "")


def _list_runtime_tracing_specs(factory: FactoryProtocol | None, **_kwargs: Any) -> _StaticResult:
    lines = "\n".join(
        f"  {entry['spec']}\n      - {entry['description']}" for entry in _RUNTIME_TRACE_SPECS
    )
    return _StaticResult(f"Available runtime trace specifications:\n{lines}")


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = [
    Operation(
        name="get_application_log",
        description=(
            "Download a log file from the appliance by its relative path. "
            "Use start and length to retrieve long logs in parts."
        ),
        category="Logging & Diagnostics",
        tags=["log", "application", "audit", "download", "diagnostics"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=True,
                default=None,
                description='Relative path of the log file to retrieve (e.g. "audit.log")',
            ),
            OperationParam(
                name="length",
                type="int",
                required=False,
                default=50,
                description="Number of lines to retrieve (default: 50)",
            ),
            OperationParam(
                name="start",
                type="int",
                required=False,
                default=1,
                description="Line number to start reading from (default: 1)",
            ),
        ],
        pyivia_call=_get_application_log,
    ),
    Operation(
        name="clear_application_log",
        description=(
            "Truncate an application log file on the appliance. "
            "The file remains but its contents are erased."
        ),
        category="Logging & Diagnostics",
        tags=["log", "application", "clear", "truncate", "audit"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=True,
                default=None,
                description='The log file path to clear (e.g. "audit.log")',
            ),
        ],
        pyivia_call=_clear_application_log,
        confirmation_message=(
            "This will clear the contents of log file '{path}'. "
            "Log file entries will be permanently erased. Do you want to proceed?"
        ),
    ),
    Operation(
        name="delete_application_log",
        description=(
            "Permanently delete an application log file from the appliance. "
            "This action cannot be undone."
        ),
        category="Logging & Diagnostics",
        tags=["log", "application", "delete", "remove", "audit"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="path",
                type="str",
                required=True,
                default=None,
                description='The log file path to delete (e.g. "audit.log")',
            ),
        ],
        pyivia_call=_delete_application_log,
        confirmation_message=(
            "This will permanently delete log file '{path}'. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
    Operation(
        name="set_runtime_tracing",
        description=(
            "Set the JVM trace specification for the AAC/Federation Runtime Liberty server. "
            "Takes effect immediately; no restart required."
        ),
        category="Logging & Diagnostics",
        tags=["trace", "tracing", "runtime", "jvm", "debug", "logging", "aac", "federation"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="trace_specification",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "JVM trace specification string "
                    '(e.g. "com.tivoli.am.fim.trustserver.sts.utilities.*=all"). '
                    "Omit or pass null to reset tracing to default level."
                ),
            ),
        ],
        pyivia_call=_set_runtime_tracing,
        confirmation_message=(
            "This will update the runtime trace specification. "
            "Trace output volume may increase significantly. Do you want to proceed?"
        ),
    ),
    Operation(
        name="list_runtime_tracing_specs",
        description=(
            "List the available JVM runtime tracing specifications for use with "
            "set_runtime_tracing. Returns a static list; no appliance credentials required."
        ),
        category="Logging & Diagnostics",
        tags=["trace", "tracing", "spec", "jvm", "runtime", "list"],
        read_only=True,
        static=True,
        parameters=[],  # No credentials needed — static result
        pyivia_call=_list_runtime_tracing_specs,
    ),
    Operation(
        name="list_remote_syslog",
        description=(
            "Retrieve the list of all remote syslog forwarding policies configured on the appliance."
        ),
        category="Logging & Diagnostics",
        tags=["syslog", "rsyslog", "remote", "forwarding", "logging", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_remote_syslog,
    ),
    Operation(
        name="add_remote_syslog_server",
        description=(
            "Add or replace a remote syslog forwarding server in the appliance policy. "
            "If a server with the same name already exists it will be replaced; "
            "otherwise a new entry is appended to the policy list."
        ),
        category="Logging & Diagnostics",
        tags=["syslog", "rsyslog", "remote", "forwarding", "logging", "add", "update", "server"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="server",
                type="str",
                required=True,
                default=None,
                description="IP address or hostname of the remote syslog server.",
            ),
            OperationParam(
                name="port",
                type="int | None",
                required=False,
                default=None,
                description="Port on which the remote syslog server is listening.",
            ),
            OperationParam(
                name="debug",
                type="bool | None",
                required=False,
                default=None,
                description="Whether to start the forwarder process in debug mode.",
            ),
            OperationParam(
                name="protocol",
                type="str",
                required=True,
                default=None,
                description='Transport protocol: "udp", "tcp", or "tls".',
            ),
            OperationParam(
                name="format",
                type="str",
                required=False,
                default=None,
                description='Syslog message format: "rfc-3164" or "rfc-5424".',
            ),
            OperationParam(
                name="keyfile",
                type="str",
                required=False,
                default=None,
                description=(
                    'SSL key database label for TLS connections (required when protocol is "tls").'
                ),
            ),
            OperationParam(
                name="ca_certificate",
                type="str",
                required=False,
                default=None,
                description="Label of the CA certificate in the key file (required for TLS).",
            ),
            OperationParam(
                name="client_certificate",
                type="str",
                required=False,
                default=None,
                description=("Label of the client certificate for mutual TLS authentication."),
            ),
            OperationParam(
                name="permitted_peers",
                type="str",
                required=False,
                default=None,
                description=(
                    "Subject DN of the remote syslog server. "
                    "If omitted, any certificate signed by the CA is accepted."
                ),
            ),
            OperationParam(
                name="sources",
                type="list",
                required=False,
                default=None,
                description=(
                    "Log sources to forward. Each entry is a dict with keys: "
                    "name, tag, facility, severity "
                    '(e.g. {"name": "WebSEAL:default:request.log", '
                    '"tag": "WebSEAL", "facility": "local0", "severity": "debug"}).'
                ),
            ),
        ],
        pyivia_call=_add_remote_syslog_server,
        confirmation_message=(
            "This will add or replace the remote syslog server '{server}' "
            "in the forwarding policy. Do you want to proceed?"
        ),
    ),
    Operation(
        name="update_remote_syslog_policy",
        description=("Update a specific remote syslog forwarding policy entry by its UUID."),
        category="Logging & Diagnostics",
        tags=["syslog", "rsyslog", "remote", "forwarding", "logging", "update", "policy"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="uuid",
                type="str",
                required=True,
                default=None,
                description=(
                    "UUID of the remote syslog forwarding policy to update. "
                    "This is the 'id' field of the policy returned by list_remote_syslog."
                ),
            ),
            OperationParam(
                name="server",
                type="str",
                required=False,
                default=None,
                description="IP address or hostname of the remote syslog server.",
            ),
            OperationParam(
                name="port",
                type="int | None",
                required=False,
                default=None,
                description="Port on which the remote syslog server is listening.",
            ),
            OperationParam(
                name="debug",
                type="bool | None",
                required=False,
                default=None,
                description="Whether to start the forwarder process in debug mode.",
            ),
            OperationParam(
                name="protocol",
                type="str",
                required=False,
                default=None,
                description='Transport protocol: "udp", "tcp", or "tls".',
            ),
            OperationParam(
                name="format",
                type="str",
                required=False,
                default=None,
                description='Syslog message format: "rfc-3164" or "rfc-5424".',
            ),
            OperationParam(
                name="keyfile",
                type="str",
                required=False,
                default=None,
                description=(
                    'SSL key database label for TLS connections (required when protocol is "tls").'
                ),
            ),
            OperationParam(
                name="ca_certificate",
                type="str",
                required=False,
                default=None,
                description="Label of the CA certificate in the key file (required for TLS).",
            ),
            OperationParam(
                name="client_certificate",
                type="str",
                required=False,
                default=None,
                description=("Label of the client certificate for mutual TLS authentication."),
            ),
            OperationParam(
                name="permitted_peers",
                type="str",
                required=False,
                default=None,
                description=(
                    "Subject DN of the remote syslog server. "
                    "If omitted, any certificate signed by the CA is accepted."
                ),
            ),
            OperationParam(
                name="sources",
                type="list",
                required=False,
                default=None,
                description=(
                    "Log sources to forward. Each entry is a dict with keys: "
                    "name, tag, facility, severity."
                ),
            ),
        ],
        pyivia_call=_update_remote_syslog_policy,
        confirmation_message=(
            "This will update the remote syslog forwarding policy '{uuid}'. Settings that are not "
            "supplied keep their current values. Do you want to proceed?"
        ),
    ),
]
