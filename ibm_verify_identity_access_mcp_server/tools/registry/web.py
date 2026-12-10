"""
WebSEAL / Reverse Proxy operation descriptors.
"""

from __future__ import annotations

from typing import Any

from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _AUTH_PARAMS,
    FactoryProtocol,
    Operation,
    OperationParam,
)
from ibm_verify_identity_access_mcp_server.tools.utils import validate_path_segment

__all__ = ["OPERATIONS"]

_WEBSEAL_ID_REQUIRED = OperationParam(
    name="webseal_id",
    type="str",
    required=True,
    default=None,
    description='The name/ID of the WebSEAL instance (e.g. "default")',
)


# ---------------------------------------------------------------------------
# Web runtime
# ---------------------------------------------------------------------------


def _web_runtime_status(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_web_settings().runtime_component.get_status()


def _configure_web_runtime(
    factory: FactoryProtocol,
    ps_mode: str = "",
    user_registry: str = "",
    admin_password: str = "",
    ldap_password: str | None = None,
    admin_cert_lifetime: str | None = "365",
    ssl_compliance: str | None = None,
    ldap_host: str | None = None,
    ldap_port: str | None = None,
    isam_domain: str | None = None,
    ldap_dn: str | None = None,
    ldap_suffix: str | None = None,
    ldap_ssl_db: str | None = None,
    ldap_ssl_label: str | None = None,
    isam_host: str | None = None,
    isam_port: str | None = None,
    local_interface_only: bool | None = None,
    ldap_force_clean: str | None = None,
    ldap_clean_all: str | None = None,
    clean_ldap: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_web_settings().runtime_component.configure(
        ps_mode=ps_mode,
        user_registry=user_registry,
        admin_password=admin_password,
        ldap_password=ldap_password,
        admin_cert_lifetime=admin_cert_lifetime,
        ssl_compliance=ssl_compliance,
        ldap_host=ldap_host,
        ldap_port=ldap_port,
        isam_domain=isam_domain,
        ldap_dn=ldap_dn,
        ldap_suffix=ldap_suffix,
        ldap_ssl_db=ldap_ssl_db,
        ldap_ssl_label=ldap_ssl_label,
        isam_host=isam_host,
        isam_port=isam_port,
        local_interface_only=local_interface_only,
        ldap_force_clean=ldap_force_clean,
        ldap_clean_all=ldap_clean_all,
        clean_ldap=clean_ldap,
    )


def _unconfigure_web_runtime(
    factory: FactoryProtocol,
    ldap_dn: str | None = None,
    ldap_pwd: str | None = None,
    clean: bool | None = None,
    force: bool | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_web_settings().runtime_component.unconfigure(
        ldap_dn=ldap_dn,
        ldap_pwd=ldap_pwd,
        clean=clean,
        force=force,
    )


def _get_runtime_configuration_file_entry(
    factory: FactoryProtocol,
    resource: str = "",
    stanza: str = "",
    entry: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_web_settings().runtime_component.get_configuration_file_entry(
        resource=validate_path_segment(resource, "resource"),
        stanza=validate_path_segment(stanza, "stanza"),
        entry=None if entry is None else validate_path_segment(entry, "entry"),
    )


# ---------------------------------------------------------------------------
# Instances
# ---------------------------------------------------------------------------


def _list_instances(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_web_settings().reverse_proxy.list_instances()


def _restart_instance(factory: FactoryProtocol, webseal_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_web_settings().reverse_proxy.restart_instance(
        validate_path_segment(webseal_id, "webseal_id")
    )


def _create_instance(
    factory: FactoryProtocol,
    inst_name: str = "",
    appliance_host: str = "",
    admin_id: str = "",
    admin_pwd: str = "",
    listening_port: str = "",
    domain: str = "",
    ssl_yn: str = "no",
    key_file: str | None = None,
    cert_label: str | None = None,
    ssl_port: str | None = None,
    http_yn: str = "yes",
    http_port: str | None = None,
    https_yn: str = "yes",
    https_port: str | None = None,
    nw_interface_yn: str = "no",
    ip_address: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_web_settings().reverse_proxy.create_instance(
        inst_name=inst_name,
        host=appliance_host,
        admin_id=admin_id,
        admin_pwd=admin_pwd,
        ssl_yn=ssl_yn,
        key_file=key_file,
        cert_label=cert_label,
        ssl_port=ssl_port,
        http_yn=http_yn,
        http_port=http_port,
        https_yn=https_yn,
        https_port=https_port,
        nw_interface_yn=nw_interface_yn,
        ip_address=ip_address,
        listening_port=listening_port,
        domain=domain,
    )


def _delete_instance(
    factory: FactoryProtocol,
    webseal_id: str = "",
    admin_id: str = "",
    admin_pwd: str = "",
    **_kwargs: Any,
) -> Any:
    return factory.get_web_settings().reverse_proxy.delete_instance(
        validate_path_segment(webseal_id, "webseal_id"), admin_id, admin_pwd
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = [
    # ---- Web runtime ----
    Operation(
        name="web_runtime_status",
        description=(
            "Get the operational status of the WebSEAL Web Reverse Proxy runtime component "
            "(policy server and user registry). Not the AAC runtime."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "runtime", "status", "policy-server", "web"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_web_runtime_status,
    ),
    Operation(
        name="configure_web_runtime",
        description=(
            "Configure the WebSEAL Web Reverse Proxy runtime component including "
            "policy server and user registry. Prerequisite for creating instances."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "runtime", "configure", "policy-server", "ldap", "web"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="ps_mode",
                type="str",
                required=True,
                default=None,
                description='Policy server mode — "local" or "remote"',
            ),
            OperationParam(
                name="user_registry",
                type="str",
                required=True,
                default=None,
                description='User registry type — "local" or "ldap"',
            ),
            OperationParam(
                name="admin_password",
                type="str",
                required=True,
                default=None,
                description="The security administrator (sec_master) password",
            ),
            OperationParam(
                name="ldap_password",
                type="str | None",
                required=False,
                default=None,
                description="LDAP DN password (required when ps_mode=local and user_registry=ldap)",
            ),
            OperationParam(
                name="admin_cert_lifetime",
                type="str | None",
                required=False,
                default="365",
                description="SSL certificate lifetime in days (required when ps_mode=local)",
            ),
            OperationParam(
                name="ssl_compliance",
                type="str | None",
                required=False,
                default=None,
                description="Additional SSL compliance standard (optional)",
            ),
            OperationParam(
                name="ldap_host",
                type="str | None",
                required=False,
                default=None,
                description="LDAP server hostname",
            ),
            OperationParam(
                name="ldap_port",
                type="str | None",
                required=False,
                default=None,
                description="LDAP server port",
            ),
            OperationParam(
                name="isam_domain",
                type="str | None",
                required=False,
                default=None,
                description="IVIA domain name (required unless both ps_mode and user_registry are local)",
            ),
            OperationParam(
                name="ldap_dn",
                type="str | None",
                required=False,
                default=None,
                description="DN used when contacting the user registry",
            ),
            OperationParam(
                name="ldap_suffix",
                type="str | None",
                required=False,
                default=None,
                description="LDAP suffix for IVIA secAuthority data",
            ),
            OperationParam(
                name="ldap_ssl_db",
                type="str | None",
                required=False,
                default=None,
                description="Key file containing the certificate for LDAP SSL",
            ),
            OperationParam(
                name="ldap_ssl_label",
                type="str | None",
                required=False,
                default=None,
                description="SSL certificate label for LDAP (only with ldap_ssl_db)",
            ),
            OperationParam(
                name="isam_host",
                type="str | None",
                required=False,
                default=None,
                description="IVIA policy server hostname",
            ),
            OperationParam(
                name="isam_port",
                type="str | None",
                required=False,
                default=None,
                description="Policy server port (required when ps_mode=remote)",
            ),
            OperationParam(
                name="local_interface_only",
                type="bool | None",
                required=False,
                default=None,
                description="Configure local policy server/registry to listen on localhost only",
            ),
            OperationParam(
                name="ldap_force_clean",
                type="str | None",
                required=False,
                default=None,
                description="Clean registry even if another policy server is already configured against it",
            ),
            OperationParam(
                name="ldap_clean_all",
                type="str | None",
                required=False,
                default=None,
                description="Clean all user registry entries including imported user/group information",
            ),
            OperationParam(
                name="clean_ldap",
                type="str | None",
                required=False,
                default=None,
                description="Clean existing LDAP data prior to configuration (IVIA 10.0.0.0+)",
            ),
        ],
        pyivia_call=_configure_web_runtime,
        confirmation_message=(
            "This will configure the Web Reverse Proxy runtime component on the appliance. "
            "Do you want to proceed?"
        ),
    ),
    Operation(
        name="unconfigure_web_runtime",
        description=(
            "Unconfigure the WebSEAL Web Reverse Proxy runtime. "
            "All instances must be removed first. IVIA 10.0.0.0+ only."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "runtime", "unconfigure", "web"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="ldap_dn",
                type="str | None",
                required=False,
                default=None,
                description="DN used when contacting the user registry",
            ),
            OperationParam(
                name="ldap_pwd",
                type="str | None",
                required=False,
                default=None,
                description="Password for the LDAP DN",
            ),
            OperationParam(
                name="clean",
                type="bool | None",
                required=False,
                default=None,
                description="Remove all IVIA domain, user, and group information from the registry. Omit to use appliance default (false).",
            ),
            OperationParam(
                name="force",
                type="bool | None",
                required=False,
                default=None,
                description="Force unconfiguration even if it is otherwise failing. Omit to use appliance default (false).",
            ),
        ],
        pyivia_call=_unconfigure_web_runtime,
        confirmation_message=(
            "This will unconfigure the IVIA runtime component. "
            "All WebSEAL Reverse Proxy instances must be removed first. "
            "Do you want to proceed?"
        ),
    ),
    Operation(
        name="get_runtime_configuration_file_entry",
        description=(
            "Get a configuration file entry from the Web Reverse Proxy runtime component "
            "(e.g. ldap.conf, pd.conf). Omit entry to return all entries in the stanza."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "runtime", "configuration", "stanza", "ldap", "pd", "get"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="resource",
                type="str",
                required=True,
                default=None,
                description='The configuration file to read (e.g. "ldap.conf", "pd.conf", "ivmgrd.conf")',
            ),
            OperationParam(
                name="stanza",
                type="str",
                required=True,
                default=None,
                description="The name of the stanza within the configuration file",
            ),
            OperationParam(
                name="entry",
                type="str | None",
                required=False,
                default=None,
                description="Entry name to retrieve (omit to return all entries in the stanza)",
            ),
        ],
        pyivia_call=_get_runtime_configuration_file_entry,
    ),
    # ---- Instances ----
    Operation(
        name="list_instances",
        description="List the state of all configured WebSEAL Reverse Proxy instances.",
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "instance", "reverse-proxy", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_instances,
    ),
    Operation(
        name="restart_instance",
        description=(
            "Restart a WebSEAL Reverse Proxy instance. "
            "The instance will be briefly unavailable during the restart."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "instance", "restart", "reverse-proxy"],
        read_only=False,
        parameters=list(_AUTH_PARAMS) + [_WEBSEAL_ID_REQUIRED],
        pyivia_call=_restart_instance,
        confirmation_message=(
            "This will restart the WebSEAL instance. "
            "The instance will be briefly unavailable. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_instance",
        description="Create and register a new WebSEAL Reverse Proxy instance on the appliance.",
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "instance", "create", "reverse-proxy"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="inst_name",
                type="str",
                required=True,
                default=None,
                description='Name for the new WebSEAL instance (e.g. "default")',
            ),
            OperationParam(
                name="appliance_host",
                type="str",
                required=True,
                default=None,
                description="Hostname used by the policy server to contact this appliance",
            ),
            OperationParam(
                name="admin_id",
                type="str",
                required=True,
                default=None,
                description="Policy server administrator name",
            ),
            OperationParam(
                name="admin_pwd",
                type="str",
                required=True,
                default=None,
                description="Policy server administrator password",
            ),
            OperationParam(
                name="listening_port",
                type="str",
                required=True,
                default=None,
                description="Port for communication with the policy server",
            ),
            OperationParam(
                name="domain",
                type="str",
                required=True,
                default=None,
                description="The policy server domain",
            ),
            OperationParam(
                name="ssl_yn",
                type="str",
                required=False,
                default="no",
                description='Enable SSL between instance and LDAP server — "yes" or "no" (default: "no")',
            ),
            OperationParam(
                name="key_file",
                type="str | None",
                required=False,
                default=None,
                description="File containing the LDAP SSL certificate (optional)",
            ),
            OperationParam(
                name="cert_label",
                type="str | None",
                required=False,
                default=None,
                description="LDAP client certificate label (optional)",
            ),
            OperationParam(
                name="ssl_port",
                type="str | None",
                required=False,
                default=None,
                description="Port for LDAP SSL communication (optional)",
            ),
            OperationParam(
                name="http_yn",
                type="str",
                required=False,
                default="yes",
                description='Accept HTTP requests — "yes" or "no" (default: "yes")',
            ),
            OperationParam(
                name="http_port",
                type="str | None",
                required=False,
                default=None,
                description="Port to listen for HTTP requests (optional)",
            ),
            OperationParam(
                name="https_yn",
                type="str",
                required=False,
                default="yes",
                description='Accept HTTPS requests — "yes" or "no" (default: "yes")',
            ),
            OperationParam(
                name="https_port",
                type="str | None",
                required=False,
                default=None,
                description="Port to listen for HTTPS requests (optional)",
            ),
            OperationParam(
                name="nw_interface_yn",
                type="str",
                required=False,
                default="no",
                description='Use a logical network interface — "yes" or "no" (default: "no")',
            ),
            OperationParam(
                name="ip_address",
                type="str | None",
                required=False,
                default=None,
                description="IP address for the logical interface (optional)",
            ),
        ],
        pyivia_call=_create_instance,
        confirmation_message=(
            "This will create a new WebSEAL Reverse Proxy instance on the appliance. "
            "Do you want to proceed?"
        ),
    ),
    Operation(
        name="delete_instance",
        description=(
            "Permanently delete (unconfigure) a WebSEAL Reverse Proxy instance. "
            "This action cannot be undone."
        ),
        category="WebSEAL / Reverse Proxy",
        tags=["webseal", "instance", "delete", "remove", "reverse-proxy"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            _WEBSEAL_ID_REQUIRED,
            OperationParam(
                name="admin_id",
                type="str",
                required=True,
                default=None,
                description="Policy server administrator name",
            ),
            OperationParam(
                name="admin_pwd",
                type="str",
                required=True,
                default=None,
                description="Policy server administrator password",
            ),
        ],
        pyivia_call=_delete_instance,
        confirmation_message=(
            "This will permanently delete the WebSEAL instance. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
]
