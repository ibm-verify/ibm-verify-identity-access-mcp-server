"""
System operation descriptors.
"""

from __future__ import annotations

import json
import os
import re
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
    keep_existing_value,
    validate_local_path,
    validate_path_segment,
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
# Date/time
# ---------------------------------------------------------------------------


def _get_date_time(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().date_time.get()


def _update_date_time(
    factory: FactoryProtocol,
    date_time: str = "",
    enable_ntp: bool | None = None,
    ntp_servers: str | None = None,
    time_zone: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update the date/time settings, preserving every setting the caller did not supply.

    The appliance requires ``dateTime``, ``enableNtp``, ``ntpServers`` and ``timeZone`` on
    every update, so omitted NTP settings and time zone are read from the current
    configuration. The current server list is returned as ``[{"ntpServer": ...}]`` and is
    joined back into the comma-separated string the update expects.

    Raises:
        ValueError: If the current configuration cannot be interpreted.
    """
    date_time_settings = factory.get_system_settings().date_time
    current = date_time_settings.get()
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError("The current date and time settings could not be read.")

    ntp_config = current.json.get("ntpConfig") or {}
    current_servers = ",".join(
        entry["ntpServer"]
        for entry in ntp_config.get("ntpServers") or []
        if isinstance(entry, dict) and entry.get("ntpServer")
    )

    return date_time_settings.update(
        ntp_servers=keep_existing_value(ntp_servers, current_servers),
        time_zone=keep_existing_value(time_zone, current.json.get("timeZone")),
        date_time=date_time,
        enable_ntp=keep_existing_value(enable_ntp, ntp_config.get("enableNtp")),
    )


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


def _list_network_interfaces(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().interfaces.list_interfaces()


def _list_lmi_users(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().sysaccount.get_users()


def _list_lmi_groups(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().sysaccount.get_groups()


def _get_fips_mode(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().fixpacks.get_fips_mode()


def _list_fixpacks(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().fixpacks.list_fixpacks()


def _list_hosts_file_records(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().hosts_file.list_records()


def _get_activated_modules(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().licensing.get_activated_modules()


def _get_runtime_db(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().runtime_db.get_db()


def _list_extensions(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().extensions.list_extensions()


def _get_dns(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().dns.get()


def _update_dns(
    factory: FactoryProtocol,
    auto: bool | None = None,
    auto_from_interface: str | None = None,
    primary_server: str | None = None,
    secondary_server: str | None = None,
    tertiary_server: str | None = None,
    search_domains: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update the DNS configuration, preserving every setting the caller did not supply.

    The appliance treats the update as a full replacement and documents all six fields as
    required, so omitted values are read from the current configuration. Pass an empty
    string to clear a server or the search domains.

    Raises:
        ValueError: If the current configuration cannot be interpreted.
    """
    dns = factory.get_system_settings().dns
    current = dns.get()
    if not current.success:
        return current
    if not isinstance(current.json, dict):
        raise ValueError("The current DNS configuration could not be read.")

    return dns.update(
        auto=keep_existing_value(auto, current.json.get("auto")),
        auto_from_interface=keep_existing_value(
            auto_from_interface, current.json.get("autoFromInterface")
        ),
        primary_server=keep_existing_value(primary_server, current.json.get("primaryServer")),
        secondary_server=keep_existing_value(secondary_server, current.json.get("secondaryServer")),
        tertiary_server=keep_existing_value(tertiary_server, current.json.get("tertiaryServer")),
        search_domains=keep_existing_value(search_domains, current.json.get("searchDomains")),
    )


def _get_cluster(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().cluster.get()


# ---------------------------------------------------------------------------
# Advanced tuning parameters
# ---------------------------------------------------------------------------


def _list_advanced_tuning_parameters(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().advanced_tuning.list_parameters()


def _create_advanced_tuning_parameter(
    factory: FactoryProtocol,
    key: str = "",
    value: str = "",
    comment: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().advanced_tuning.create_parameter(
        key=key, value=value, comment=comment
    )


def _update_advanced_tuning_parameter(
    factory: FactoryProtocol,
    atp_id: str = "",
    key: str | None = None,
    value: str | None = None,
    comment: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update an advanced tuning parameter, preserving every setting the caller did not supply.

    The appliance replaces the whole parameter on PUT, so an omitted comment would be
    cleared. pyivia has no single-parameter GET, so the parameter is found in the listing.

    Raises:
        ValueError: If the parameter does not exist or the listing is unexpected.
    """
    valid_id = validate_path_segment(atp_id, "atp_id")
    tuning = factory.get_system_settings().advanced_tuning
    listing = tuning.list_parameters()
    if not listing.success:
        return listing
    if not isinstance(listing.json, list):
        raise ValueError("Unexpected response when reading advanced tuning parameters.")

    current: dict[str, Any] | None = next(
        (p for p in listing.json if isinstance(p, dict) and p.get("uuid") == valid_id), None
    )
    if current is None:
        raise ValueError(f"Advanced tuning parameter '{atp_id}' was not found.")

    return tuning.update_parameter(
        atp_id=valid_id,
        key=keep_existing_value(key, current.get("key")),
        value=keep_existing_value(value, current.get("value")),
        comment=keep_existing_value(comment, current.get("comment")),
    )


def _delete_advanced_tuning_parameter(
    factory: FactoryProtocol, atp_id: str = "", **_kwargs: Any
) -> Any:
    return factory.get_system_settings().advanced_tuning.delete_parameter(
        atp_id=validate_path_segment(atp_id, "atp_id")
    )


# ---------------------------------------------------------------------------
# Network routes, SSL, snapshots, file downloads
# ---------------------------------------------------------------------------


def _list_static_routes(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().static_routes.list_routes()


def _parse_optional_int(value: str | int | None, param_name: str) -> int | None:
    """Return ``value`` as an int, or ``None`` when it was not supplied.

    Raises:
        ValueError: If ``value`` is supplied but is not a whole number.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError(f"'{param_name}' must be a whole number.") from None


def _create_static_route(
    factory: FactoryProtocol,
    address: str = "",
    mask_or_prefix: str | None = None,
    enabled: bool = True,
    gateway: str | None = None,
    interface_uuid: str | None = None,
    metric: str | None = None,
    comment: str | None = None,
    table: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().static_routes.create_route(
        address=address,
        mask_or_prefix=mask_or_prefix,
        enabled=enabled,
        gateway=gateway,
        interface_uuid=interface_uuid,
        metric=_parse_optional_int(metric, "metric"),
        comment=comment,
        table=table,
    )


def _update_static_route(
    factory: FactoryProtocol,
    route_uuid: str = "",
    address: str | None = None,
    mask_or_prefix: str | None = None,
    enabled: bool | None = None,
    gateway: str | None = None,
    interface_uuid: str | None = None,
    metric: str | None = None,
    comment: str | None = None,
    table: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Update a static route, preserving every setting the caller did not supply.

    The appliance requires ``enabled`` and ``address`` on every update and replaces the
    whole route, so omitted fields would otherwise be cleared or reset (including the
    metric). pyivia has no single-route GET, so the route is found in the full listing.

    Raises:
        ValueError: If the route does not exist, or ``metric`` is not a whole number.
    """
    validate_path_segment(route_uuid, "route_uuid")
    new_metric = _parse_optional_int(metric, "metric")
    routes = factory.get_system_settings().static_routes
    listing = routes.list_routes()
    if not listing.success:
        return listing

    current: dict[str, Any] | None = next(
        (r for r in (listing.json or {}).get("staticRoutes", []) if r.get("uuid") == route_uuid),
        None,
    )
    if current is None:
        raise ValueError(f"Static route '{route_uuid}' was not found.")

    return routes.update_route(
        route_uuid,
        address=keep_existing_value(address, current.get("address")),
        mask_or_prefix=keep_existing_value(mask_or_prefix, current.get("maskOrPrefix")),
        enabled=keep_existing_value(enabled, current.get("enabled")),
        gateway=keep_existing_value(gateway, current.get("gateway")),
        interface_uuid=keep_existing_value(interface_uuid, current.get("interfaceUUID")),
        metric=keep_existing_value(new_metric, current.get("metric")),
        comment=keep_existing_value(comment, current.get("comment")),
        table=keep_existing_value(table, current.get("table")),
    )


def _create_network_interface(
    factory: FactoryProtocol,
    name: str | None = None,
    label: str | None = None,
    comment: str | None = None,
    enabled: bool = True,
    vlan_id: str | None = None,
    **_kwargs: Any,
) -> Any:
    # The appliance rejects a create request (500, empty body) unless "ipv4" and "ipv6" are
    # present, and pyivia drops them when empty, so send an explicit DHCP-disabled definition
    # with no addresses.
    resp = factory.get_system_settings().interfaces.create_interface(
        name=name,
        comment=comment,
        label=label,
        enabled=enabled,
        vlan_id=vlan_id,
        ipv4={
            "dhcp": {
                "enabled": False,
                "allowManagement": False,
                "providesDefaultRoute": False,
            },
            "addresses": [],
        },
        ipv6={"dhcp": {"enabled": False, "allowManagement": False}, "addresses": []},
    )
    # The appliance answers a successful create with 201, but pyivia only accepts 200.
    resp.success = resp.status_code in (200, 201)
    return resp


def _update_network_interface(
    factory: FactoryProtocol,
    interface_uuid: str = "",
    name: str | None = None,
    comment: str | None = None,
    enabled: bool | None = None,
    vlan_id: str | None = None,
    bonding_mode: str | None = None,
    bonded_to: str | None = None,
    ipv4_address: str | None = None,
    ipv4_mask_or_prefix: str | None = None,
    ipv4_allow_management: bool | None = None,
    ipv4_enabled: bool | None = None,
    ipv4_dhcp_enabled: bool | None = None,
    ipv4_dhcp_allow_management: bool | None = None,
    ipv4_dhcp_default_route: bool | None = None,
    ipv6_address: str | None = None,
    ipv6_prefix_length: str | None = None,
    ipv6_allow_management: bool | None = None,
    ipv6_enabled: bool | None = None,
    ipv6_dhcp_enabled: bool | None = None,
    **_kwargs: Any,
) -> Any:
    """Update a network interface, preserving every setting the caller did not supply.

    pyivia's ``update_interface`` PUTs a complete interface definition and fills unset
    arguments with defaults (DHCP on, management access off, IPv6 off), which could
    lock the caller out of the appliance. This wrapper therefore reads the current
    interface first and only overrides the fields that were explicitly provided.

    Raises:
        ValueError: If the interface does not exist, or if it has more than one static
            address per IP family (pyivia can only write a single address per family, so
            the others would be silently dropped).
    """
    validate_path_segment(interface_uuid, "interface_uuid")
    interfaces = factory.get_system_settings().interfaces
    listing = interfaces.list_interfaces()
    if not listing.success:
        return listing

    current: dict[str, Any] | None = next(
        (i for i in (listing.json or {}).get("interfaces", []) if i.get("uuid") == interface_uuid),
        None,
    )
    if current is None:
        raise ValueError(f"Network interface '{interface_uuid}' was not found.")

    ipv4 = current.get("ipv4") or {}
    ipv6 = current.get("ipv6") or {}
    ipv4_dhcp = ipv4.get("dhcp") or {}
    ipv6_dhcp = ipv6.get("dhcp") or {}
    ipv4_addrs = ipv4.get("addresses") or []
    ipv6_addrs = ipv6.get("addresses") or []
    if len(ipv4_addrs) > 1 or len(ipv6_addrs) > 1:
        raise ValueError(
            f"Network interface '{interface_uuid}' has multiple static addresses in one IP "
            "family; updating it would discard all but one. Use the appliance LMI instead."
        )
    cur4 = ipv4_addrs[0] if ipv4_addrs else {}
    cur6 = ipv6_addrs[0] if ipv6_addrs else {}

    return interfaces.update_interface(
        interface_uuid,
        name=keep_existing_value(name, current.get("name")),
        comment=keep_existing_value(comment, current.get("comment")),
        enabled=keep_existing_value(enabled, current.get("enabled")),
        vlan_id=keep_existing_value(vlan_id, current.get("vlanId")),
        bonding_mode=keep_existing_value(bonding_mode, current.get("bondingMode")),
        bonded_to=keep_existing_value(bonded_to, current.get("bondedTo")),
        ipv4_address=keep_existing_value(ipv4_address, cur4.get("address")),
        ipv4_mask_or_prefix=keep_existing_value(ipv4_mask_or_prefix, cur4.get("maskOrPrefix")),
        ipv4_broadcast_address=cur4.get("broadcastAddress"),
        ipv4_allow_management=keep_existing_value(
            ipv4_allow_management, cur4.get("allowManagement")
        ),
        ipv4_enabled=keep_existing_value(ipv4_enabled, cur4.get("enabled")),
        ipv4_dhcp_enabled=keep_existing_value(ipv4_dhcp_enabled, ipv4_dhcp.get("enabled")),
        ipv4_dhcp_allow_management=keep_existing_value(
            ipv4_dhcp_allow_management, ipv4_dhcp.get("allowManagement")
        ),
        ipv4_dhcp_default_route=keep_existing_value(
            ipv4_dhcp_default_route, ipv4_dhcp.get("providesDefaultRoute")
        ),
        ipv4_dhcp_route_metric=ipv4_dhcp.get("routeMetric"),
        ipv4_override_subnet_checking=ipv4.get("overrideSubnetChecking"),
        ipv6_address=keep_existing_value(ipv6_address, cur6.get("address")),
        ipv6_prefix_length=keep_existing_value(ipv6_prefix_length, cur6.get("prefixLength")),
        ipv6_allow_management=keep_existing_value(
            ipv6_allow_management, cur6.get("allowManagement")
        ),
        ipv6_enabled=keep_existing_value(ipv6_enabled, cur6.get("enabled")),
        ipv6_dhcp_enabled=keep_existing_value(ipv6_dhcp_enabled, ipv6_dhcp.get("enabled")),
        ipv6_dhcp_allow_management=ipv6_dhcp.get("allowManagement"),
    )


def _delete_network_interface(
    factory: FactoryProtocol, interface_uuid: str = "", **_kwargs: Any
) -> Any:
    return factory.get_system_settings().interfaces.delete_interface(
        validate_path_segment(interface_uuid, "interface_uuid")
    )


# ---------------------------------------------------------------------------
# Network general
# ---------------------------------------------------------------------------


def _get_network_general(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().general.get()


def _update_hostname(factory: FactoryProtocol, hostname: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().general.update_hostname(hostname)


# ---------------------------------------------------------------------------
# Hosts file
# ---------------------------------------------------------------------------


def _get_hosts_file_record(factory: FactoryProtocol, address: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().hosts_file.get_record(
        validate_path_segment(address, "address")
    )


def _create_hosts_file_record(
    factory: FactoryProtocol,
    address: str = "",
    hostnames: str = "",
    **_kwargs: Any,
) -> Any:
    hostname_list = [h.strip() for h in hostnames.split(",") if h.strip()]
    return factory.get_system_settings().hosts_file.create_record(address, hostname_list)


def _add_hostname_to_record(
    factory: FactoryProtocol,
    address: str = "",
    hostname: str = "",
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().hosts_file.update_record(
        validate_path_segment(address, "address"), hostname=hostname
    )


def _delete_hosts_file_record(factory: FactoryProtocol, address: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().hosts_file.delete_record(
        address=validate_path_segment(address, "address")
    )


def _delete_hostname_from_record(
    factory: FactoryProtocol,
    address: str = "",
    hostname: str = "",
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().hosts_file.delete_host_name(
        address=validate_path_segment(address, "address"),
        host_name=validate_path_segment(hostname, "hostname"),
    )


def _list_ssl_databases(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.list_databases()


def _get_ssl_database(factory: FactoryProtocol, kdb_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.get_database(
        validate_path_segment(kdb_id, "kdb_id")
    )


def _local_file_dir() -> str:
    """Return the configured local file directory or raise ``ValueError`` if unset."""
    base_dir = _config.get_local_file_dir()
    if base_dir is None:
        raise ValueError("Local file operations are not enabled.")
    return base_dir


def _import_ssl_database(
    factory: FactoryProtocol,
    kdb_file: str = "",
    sth_file: str = "",
    **_kwargs: Any,
) -> Any:
    """Import an SSL certificate database (KDB + stash file pair) from local paths.

    Both ``kdb_file`` and ``sth_file`` are validated to be existing files within
    the configured local file directory before any I/O is performed.
    """
    base_dir = _local_file_dir()
    kdb_abs = validate_local_path(kdb_file, base_dir, must_exist=True)
    sth_abs = validate_local_path(sth_file, base_dir, must_exist=True)
    return factory.get_system_settings().ssl_certificates.import_database(
        kdb_file=str(kdb_abs), sth_file=str(sth_abs)
    )


def _get_ssl_personal_cert(
    factory: FactoryProtocol, kdb_id: str = "", label: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_system_settings().ssl_certificates.get_personal(
        validate_path_segment(kdb_id, "kdb_id"),
        label=None if label is None else validate_path_segment(label, "label"),
    )


def _list_ssl_personal_certs(factory: FactoryProtocol, kdb_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.get_personal(
        validate_path_segment(kdb_id, "kdb_id")
    )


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
    validate_path_segment(kdb_id, "kdb_id")
    src = validate_local_path(local_path, _local_file_dir(), must_exist=True)

    return factory.get_system_settings().ssl_certificates.import_personal(
        kdb_id, str(src), password=pkcs12_password, label=label
    )


def _get_ssl_signer_cert(
    factory: FactoryProtocol, kdb_id: str = "", label: str | None = None, **_kwargs: Any
) -> Any:
    return factory.get_system_settings().ssl_certificates.get_signer(
        validate_path_segment(kdb_id, "kdb_id"),
        label=None if label is None else validate_path_segment(label, "label"),
    )


def _list_ssl_signer_certs(factory: FactoryProtocol, kdb_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().ssl_certificates.get_signer(
        validate_path_segment(kdb_id, "kdb_id")
    )


def _import_ssl_signer_cert(
    factory: FactoryProtocol,
    kdb_id: str = "",
    local_path: str = "",
    label: str | None = None,
    **_kwargs: Any,
) -> Any:
    """Import a signer (CA/trust anchor) certificate from a local PEM file into an SSL keystore.

    ``local_path`` is validated to be an existing file inside the configured local
    file directory before it is handed to pyivia.
    """
    validate_path_segment(kdb_id, "kdb_id")
    src = validate_local_path(local_path, _local_file_dir(), must_exist=True)

    return factory.get_system_settings().ssl_certificates.import_signer(
        kdb_id, str(src), label=label
    )


def _load_ssl_signer_cert(
    factory: FactoryProtocol,
    kdb_id: str = "",
    server: str = "",
    port: str = "",
    label: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().ssl_certificates.load_signer(
        validate_path_segment(kdb_id, "kdb_id"),
        server=server,
        port=_parse_optional_int(port, "port"),
        label=label,
    )


def _delete_ssl_signer_cert(
    factory: FactoryProtocol, kdb_id: str = "", label: str = "", **_kwargs: Any
) -> Any:
    return factory.get_system_settings().ssl_certificates.delete_signer(
        validate_path_segment(kdb_id, "kdb_id"), label=validate_path_segment(label, "label")
    )


def _create_ssl_database(
    factory: FactoryProtocol,
    kdb_name: str = "",
    db_type: str | None = None,
    token_label: str | None = None,
    passcode: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().ssl_certificates.create_database(
        kdb_name, db_type=db_type, token_label=token_label, passcode=passcode
    )


def _create_ssl_self_signed_cert(
    factory: FactoryProtocol,
    kdb: str = "",
    label: str = "",
    dn: str = "",
    expire: str = "",
    default: str | None = None,
    size: str | None = None,
    signature_algorithm: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().ssl_certificates.create_self_signed(
        kdb=validate_path_segment(kdb, "kdb"),
        label=label,
        dn=dn,
        expire=_parse_optional_int(expire, "expire"),
        default=default,
        size=_parse_optional_int(size, "size"),
        signature_algorithm=signature_algorithm,
    )


def _list_snapshots(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().snapshot.list()


def _file_content_bytes(data: Any) -> bytes:
    """Coerce the body of a pyivia file-download response to ``bytes``.

    Raises:
        ValueError: If the body is not file content.
    """
    if isinstance(data, str):
        return data.encode()
    if isinstance(data, bytes | bytearray):
        return bytes(data)
    raise ValueError(
        f"Unexpected response from the appliance: expected file content but received "
        f"{type(data).__name__}."
    )


def _download_snapshot(
    factory: FactoryProtocol,
    snapshot_id: str = "",
    local_path: str = "",
    **_kwargs: Any,
) -> Any:
    """Download a snapshot from the appliance to a local path on the MCP server host.

    ``local_path`` is validated to reside within the configured local file directory
    before any I/O is performed. The snapshot is fetched with
    ``GET /snapshots/download?record_ids=<id>`` (the endpoint in the REST documentation)
    and only written locally once the appliance has reported success, so a failed
    download never touches an existing local file.
    """
    validate_path_segment(snapshot_id, "snapshot_id")
    base_dir = _local_file_dir()
    dest = validate_local_path(local_path, base_dir, must_exist=False)

    # pyivia's Snapshot.download() requests GET /snapshots/{id} with
    # "Accept: application/octet-stream", which the appliance rejects (405), and writes the
    # response body to the destination whatever the status. Use the client directly so the
    # write goes through write_local_file(). The appliance also returns 405 for
    # /snapshots/download when Accept is application/octet-stream, so keep "*/*".
    resp = factory.get_system_settings().snapshot._client.get(
        "/snapshots/download",
        accept_type="*/*",
        parameters={"record_ids": snapshot_id},
    )
    resp.success = resp.status_code == 200
    if not resp.success:
        return resp

    write_local_file(dest, _file_content_bytes(resp.data), base_dir)
    return _StaticResult(
        f"Snapshot downloaded successfully to '{os.path.relpath(dest, base_dir)}' "
        "in the local file directory."
    )


def _apply_snapshot(factory: FactoryProtocol, snapshot_id: str = "", **_kwargs: Any) -> Any:
    """Apply a configuration snapshot with ``POST /snapshots/apply/{snapshot_id}``.

    pyivia's ``Snapshot.apply()`` sends ``Accept: application/json``, for which the
    appliance answers 404 even for a valid snapshot id. With ``Accept: */*`` the endpoint
    behaves as documented (204 on success, 400 for an invalid id), so use the client directly.
    """
    snapshot_id = validate_path_segment(snapshot_id, "snapshot_id")
    resp = factory.get_system_settings().snapshot._client.post(
        f"/snapshots/apply/{snapshot_id}",
        accept_type="*/*",
    )
    resp.success = resp.status_code == 204
    return resp


def _delete_snapshot(factory: FactoryProtocol, snapshot_id: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().snapshot.delete(
        validate_path_segment(snapshot_id, "snapshot_id")
    )


def _create_snapshot(factory: FactoryProtocol, comment: str = "", **_kwargs: Any) -> Any:
    return factory.get_system_settings().snapshot.create(comment)


def _upload_snapshot(
    factory: FactoryProtocol,
    local_path: str = "",
    **_kwargs: Any,
) -> Any:
    """Upload a snapshot file from the local filesystem to the appliance.

    ``local_path`` is validated to be an existing file inside the configured local
    file directory before it is handed to pyivia.
    """
    src = validate_local_path(local_path, _local_file_dir(), must_exist=True)

    # pyivia's Snapshot.upload() sends "Accept: application/json", which the appliance rejects
    # with 500 "Failed to create snapshot file.", and its success check cannot match the real
    # reply: 200 OK, text/html, body '<textarea>{"result":"success","status":201}</textarea>'.
    # Rejected uploads are also 200 OK, with {"result":"error","msg":...} in the body.
    with open(src, "rb") as fh:
        resp = factory.get_system_settings().snapshot._client.post_file(
            "/snapshots", accept_type="*/*", files={"filename": fh}
        )
    match = re.search(r"<textarea[^>]*>(.*?)</textarea>", str(resp.data or ""), re.DOTALL)
    try:
        parsed = json.loads(match.group(1)) if match else None
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        resp.json = parsed
    resp.success = (
        resp.status_code == 200 and isinstance(parsed, dict) and parsed.get("result") == "success"
    )
    return resp


# ---------------------------------------------------------------------------
# Fixpacks
# ---------------------------------------------------------------------------


def _rollback_fixpack(factory: FactoryProtocol, **_kwargs: Any) -> Any:
    return factory.get_system_settings().fixpacks.rollback_fixpack()


def _install_fixpack(
    factory: FactoryProtocol,
    local_path: str = "",
    **_kwargs: Any,
) -> Any:
    """Upload and install a fixpack from the local filesystem.

    ``local_path`` is validated to be an existing file inside the configured local
    file directory before it is handed to pyivia.
    """
    src = validate_local_path(local_path, _local_file_dir(), must_exist=True)
    return factory.get_system_settings().fixpacks.install_fixpack(str(src))


# ---------------------------------------------------------------------------
# SSL — certificate request
# ---------------------------------------------------------------------------


def _create_ssl_cert_request(
    factory: FactoryProtocol,
    kdb: str = "",
    label: str = "",
    dn: str = "",
    size: str | None = None,
    signature_algorithm: str | None = None,
    **_kwargs: Any,
) -> Any:
    return factory.get_system_settings().ssl_certificates.create_certifiate_request(
        kdb=validate_path_segment(kdb, "kdb"),
        label=label,
        dn=dn,
        size=_parse_optional_int(size, "size"),
        signature_algorithm=signature_algorithm,
    )


def _get_file_downloads_directory(
    factory: FactoryProtocol, path: str = "", recursive: bool | None = None, **_kwargs: Any
) -> Any:
    # An empty path lists the root. Otherwise the path must be a safe relative path. The
    # appliance accepts it with or without a trailing slash, so any slash is stripped.
    directory = validate_remote_path(path.rstrip("/\\"), "path") if path.strip("/\\ ") else ""
    return factory.get_system_settings().file_downloads.get_directory(
        directory, recursive=recursive
    )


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

    resp = factory.get_system_settings().file_downloads.get(remote + "?type=File")
    if not resp.success:
        return resp

    write_local_file(dest, _file_content_bytes(resp.data), base_dir)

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
    # ---- Date/time ----
    Operation(
        name="get_date_time",
        description="Retrieve the current date/time settings including timezone and NTP configuration.",
        category="System / Date & Time",
        tags=["date", "time", "ntp", "timezone", "clock", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_date_time,
    ),
    Operation(
        name="update_date_time",
        description=(
            "Update the appliance date/time settings including NTP servers, timezone, "
            "and manual date/time. date_time must always be provided in local time. "
            "enable_ntp, ntp_servers and time_zone keep their current values when not supplied."
        ),
        category="System / Date & Time",
        tags=["date", "time", "ntp", "timezone", "clock", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="date_time",
                type="str",
                required=True,
                default=None,
                description=(
                    'Current local date and time in "YYYY-MM-DD HH:mm:ss" format, '
                    "expressed in the configured time_zone (NOT UTC). "
                    "MUST always be provided."
                ),
            ),
            OperationParam(
                name="enable_ntp",
                type="bool | None",
                required=False,
                default=None,
                description=(
                    "Whether to enable NTP synchronisation. Keeps the current value when omitted."
                ),
            ),
            OperationParam(
                name="ntp_servers",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Comma-separated NTP server hostnames or IPs "
                    '(e.g. "time.ibm.com,time2.ibm.com"). '
                    "Keeps the current servers when omitted; pass an empty string to clear them."
                ),
            ),
            OperationParam(
                name="time_zone",
                type="str | None",
                required=False,
                default=None,
                description=(
                    'Timezone identifier (e.g. "Australia/Brisbane"). '
                    "Keeps the current time zone when omitted."
                ),
            ),
        ],
        pyivia_call=_update_date_time,
        confirmation_message=(
            "This will set the appliance clock to '{date_time}' (local time) with these "
            "settings: time zone '{time_zone}', NTP enabled '{enable_ntp}', NTP servers "
            "'{ntp_servers}'. Settings shown as '(not supplied)' keep their current values. "
            "WARNING: an incorrect date, time or time zone can break certificate validation, "
            "token and session expiry, one-time passwords, clustering and log correlation, and "
            "can make the appliance unreachable (lockout risk). "
            "Verify date_time is the correct local time for the time zone. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Network & accounts ----
    Operation(
        name="list_network_interfaces",
        description="Retrieve configuration of all network interfaces including IPv4/IPv6, DHCP, and enabled state.",
        category="System / Network",
        tags=["network", "interface", "ipv4", "ipv6", "dhcp", "list"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_network_interfaces,
    ),
    Operation(
        name="list_lmi_users",
        description="List all Local Management Interface (LMI) user accounts configured on the appliance.",
        category="System / Accounts",
        tags=["lmi", "user", "account", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_lmi_users,
    ),
    Operation(
        name="list_lmi_groups",
        description="List all Local Management Interface (LMI) groups configured on the appliance.",
        category="System / Accounts",
        tags=["lmi", "group", "account", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_lmi_groups,
    ),
    # ---- Compliance / licensing ----
    Operation(
        name="get_fips_mode",
        description="Get the current FIPS (Federal Information Processing Standards) compliance mode.",
        category="System / Compliance",
        tags=["fips", "compliance", "security", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_fips_mode,
    ),
    Operation(
        name="list_fixpacks",
        description="List all installed fixpacks on the appliance including version and installation metadata.",
        category="System / Compliance",
        tags=["fixpack", "patch", "update", "version", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_fixpacks,
    ),
    Operation(
        name="list_hosts_file_records",
        description="List all IP address entries configured in the appliance local hosts file.",
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_hosts_file_records,
    ),
    Operation(
        name="get_activated_modules",
        description="List all currently activated licensed modules showing which IVIA capabilities are enabled.",
        category="System / Compliance",
        tags=["license", "module", "activation", "feature", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_activated_modules,
    ),
    Operation(
        name="get_runtime_db",
        description="Get the High Volume (runtime) database configuration including embedded or external DB details.",
        category="System / Configuration",
        tags=["database", "runtime", "hvdb", "db", "configuration", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_runtime_db,
    ),
    Operation(
        name="list_extensions",
        description="List all extensions installed from IBM App-Xchange including their identifiers and status.",
        category="System / Configuration",
        tags=["extension", "app-xchange", "plugin", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_extensions,
    ),
    # ---- DNS / Cluster ----
    Operation(
        name="get_dns",
        description="Get the current DNS settings including primary, secondary, tertiary servers and search domains.",
        category="System / Network",
        tags=["dns", "network", "nameserver", "dhcp", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_dns,
    ),
    Operation(
        name="update_dns",
        description=(
            "Update the DNS configuration including server addresses, search domains, "
            "and DHCP auto-configuration. Settings that are not supplied keep their "
            "current values."
        ),
        category="System / Network",
        tags=["dns", "network", "nameserver", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="auto",
                type="bool | None",
                required=False,
                default=None,
                description="True if DNS should be auto-configured via DHCP",
            ),
            OperationParam(
                name="auto_from_interface",
                type="str | None",
                required=False,
                default=None,
                description="UUID of the interface whose DHCP settings define DNS (relevant when auto=True)",
            ),
            OperationParam(
                name="primary_server",
                type="str | None",
                required=False,
                default=None,
                description="Primary DNS server IP address",
            ),
            OperationParam(
                name="secondary_server",
                type="str | None",
                required=False,
                default=None,
                description="Secondary DNS server IP address",
            ),
            OperationParam(
                name="tertiary_server",
                type="str | None",
                required=False,
                default=None,
                description="Tertiary DNS server IP address",
            ),
            OperationParam(
                name="search_domains",
                type="str | None",
                required=False,
                default=None,
                description='Comma-separated DNS search domains (e.g. "example.com,corp.example.com")',
            ),
        ],
        pyivia_call=_update_dns,
        confirmation_message=(
            "This will update the DNS configuration with: auto-configure via DHCP '{auto}', "
            "DHCP interface '{auto_from_interface}', primary server '{primary_server}', "
            "secondary server '{secondary_server}', tertiary server '{tertiary_server}', "
            "search domains '{search_domains}'. Settings shown as '(not supplied)' keep their "
            "current values. "
            "WARNING: incorrect DNS settings can break name resolution for the appliance and "
            "its connections to registries, federated partners and other services, and can "
            "make the appliance unreachable (lockout risk). "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="get_cluster",
        description="Get the cluster configuration including primary master address and database connection details.",
        category="System / Configuration",
        tags=["cluster", "ha", "replication", "database", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_cluster,
    ),
    # ---- Advanced tuning parameters ----
    Operation(
        name="list_advanced_tuning_parameters",
        description="List all Advanced Tuning Parameters — low-level key/value appliance settings.",
        category="System / Advanced Tuning",
        tags=["tuning", "advanced", "parameter", "key", "value", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_advanced_tuning_parameters,
    ),
    Operation(
        name="create_advanced_tuning_parameter",
        description="Create a new Advanced Tuning Parameter. A deploy is required for the change to take effect.",
        category="System / Advanced Tuning",
        tags=["tuning", "advanced", "parameter", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="key",
                type="str",
                required=True,
                default=None,
                description="The name/key of the advanced tuning parameter",
            ),
            OperationParam(
                name="value",
                type="str",
                required=True,
                default=None,
                description="The value of the advanced tuning parameter",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Optional description for the parameter",
            ),
        ],
        pyivia_call=_create_advanced_tuning_parameter,
        confirmation_message=(
            "This will create a new advanced tuning parameter. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="update_advanced_tuning_parameter",
        description="Update an existing Advanced Tuning Parameter by its UUID. A deploy is required.",
        category="System / Advanced Tuning",
        tags=["tuning", "advanced", "parameter", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="atp_id",
                type="str",
                required=True,
                default=None,
                description="The UUID of the advanced tuning parameter to update",
            ),
            OperationParam(
                name="key",
                type="str | None",
                required=False,
                default=None,
                description="The new name/key for the parameter (keeps the current key if omitted)",
            ),
            OperationParam(
                name="value",
                type="str | None",
                required=False,
                default=None,
                description="The new value for the parameter (keeps the current value if omitted)",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Updated description (keeps the current comment if omitted)",
            ),
        ],
        pyivia_call=_update_advanced_tuning_parameter,
        confirmation_message=(
            "This will update the advanced tuning parameter '{atp_id}': key '{key}', "
            "value '{value}', comment '{comment}'. Settings shown as '(not supplied)' keep their "
            "current values. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_advanced_tuning_parameter",
        description=(
            "Delete an Advanced Tuning Parameter by its UUID. "
            "A deploy is required. This action cannot be undone."
        ),
        category="System / Advanced Tuning",
        tags=["tuning", "advanced", "parameter", "delete", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="atp_id",
                type="str",
                required=True,
                default=None,
                description="The UUID of the advanced tuning parameter to delete",
            ),
        ],
        pyivia_call=_delete_advanced_tuning_parameter,
        confirmation_message=(
            "This will permanently delete the advanced tuning parameter. "
            "A deploy will be required. This action cannot be undone. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Routes, SSL, snapshots, file downloads ----
    Operation(
        name="list_static_routes",
        description="List all configured static network routes on the appliance.",
        category="System / Network",
        tags=["route", "static", "network", "routing", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_static_routes,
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
        name="get_ssl_signer_cert",
        description=(
            "Get signer (CA/trust anchor) certificate(s) from an SSL keystore. "
            "If label is provided, returns that certificate only; otherwise lists all."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "signer", "ca", "kdb", "get", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_KDB_ID_PARAM, _LABEL_PARAM],
        pyivia_call=_get_ssl_signer_cert,
    ),
    Operation(
        name="load_ssl_signer_cert",
        description=(
            "Load a signer (CA/trust anchor) certificate into an SSL keystore by fetching it "
            "directly from a live TLS connection to a remote server."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "signer", "ca", "kdb", "load", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            _KDB_ID_PARAM,
            OperationParam(
                name="server",
                type="str",
                required=True,
                default=None,
                description="Hostname or IP address of the server whose certificate should be loaded.",
            ),
            OperationParam(
                name="port",
                type="str",
                required=True,
                default=None,
                description="Port number on the remote server (e.g. '443').",
            ),
            OperationParam(
                name="label",
                type="str | None",
                required=False,
                default=None,
                description="Label to assign to the certificate in the keystore (optional).",
            ),
        ],
        pyivia_call=_load_ssl_signer_cert,
        pending_changes=True,
        confirmation_message=(
            "This will load the signer certificate from {server}:{port} into keystore '{kdb_id}'."
        ),
    ),
    Operation(
        name="delete_ssl_signer_cert",
        description="Delete a signer (CA/trust anchor) certificate from an SSL keystore by label.",
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "signer", "ca", "kdb", "delete", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            _KDB_ID_PARAM,
            OperationParam(
                name="label",
                type="str",
                required=True,
                default=None,
                description="Label of the signer certificate to delete.",
            ),
        ],
        pyivia_call=_delete_ssl_signer_cert,
        pending_changes=True,
        confirmation_message=(
            "This will permanently delete signer certificate '{label}' from keystore '{kdb_id}'."
        ),
    ),
    Operation(
        name="create_ssl_database",
        description=(
            "Create a new SSL certificate database (keystore) on the appliance. "
            "Supports local KDB keystores and network HSM (P11) keystores."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "keystore", "kdb", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="kdb_name",
                type="str",
                required=True,
                default=None,
                description="Unique name for the new certificate database.",
            ),
            OperationParam(
                name="db_type",
                type="str | None",
                required=False,
                default=None,
                description="Type of database: 'kdb' for local or 'p11' for network HSM (optional, defaults to 'kdb').",
            ),
            OperationParam(
                name="token_label",
                type="str | None",
                required=False,
                default=None,
                description="Token label for the certificate database (optional).",
            ),
            OperationParam(
                name="passcode",
                type="str | None",
                required=False,
                default=None,
                description="Passcode for the certificate database (optional).",
            ),
        ],
        pyivia_call=_create_ssl_database,
        pending_changes=True,
        confirmation_message="This will create a new SSL certificate database named '{kdb_name}'.",
    ),
    Operation(
        name="create_ssl_self_signed_cert",
        description=(
            "Generate a self-signed personal certificate in an SSL keystore. "
            "Creates the certificate with the given distinguished name and validity period."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "personal", "self-signed", "kdb", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="kdb",
                type="str",
                required=True,
                default=None,
                description="Name of the certificate database to create the certificate in.",
            ),
            OperationParam(
                name="label",
                type="str",
                required=True,
                default=None,
                description="Label to uniquely identify the new personal certificate.",
            ),
            OperationParam(
                name="dn",
                type="str",
                required=True,
                default=None,
                description="Distinguished name for the certificate (e.g. 'CN=myserver,O=MyOrg,C=US').",
            ),
            OperationParam(
                name="expire",
                type="str",
                required=True,
                default=None,
                description="Validity period in days (e.g. '365').",
            ),
            OperationParam(
                name="default",
                type="str | None",
                required=False,
                default=None,
                description="Whether this should be the default certificate: 'yes' or 'no' (optional).",
            ),
            OperationParam(
                name="size",
                type="str | None",
                required=False,
                default=None,
                description="Key size in bits: '1024', '2048', or '4096' (optional).",
            ),
            OperationParam(
                name="signature_algorithm",
                type="str | None",
                required=False,
                default=None,
                description="Signature algorithm to use (optional, e.g. 'SHA256WithRSA').",
            ),
        ],
        pyivia_call=_create_ssl_self_signed_cert,
        pending_changes=True,
        confirmation_message=(
            "This will create a self-signed certificate '{label}' in keystore '{kdb}' "
            "with DN '{dn}', valid for {expire} days."
        ),
    ),
    Operation(
        name="list_snapshots",
        description="List all configuration snapshots stored on the appliance.",
        category="System / Configuration",
        tags=["snapshot", "backup", "configuration", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_list_snapshots,
    ),
    Operation(
        name="apply_snapshot",
        description=(
            "Apply a configuration snapshot to the appliance, restoring it to the "
            "state captured in that snapshot."
        ),
        category="System / Configuration",
        tags=["snapshot", "backup", "restore", "apply", "configuration", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="snapshot_id",
                type="str",
                required=True,
                default=None,
                description=(
                    "ID of the snapshot to apply (e.g. 'ivia_10.0.0.0.1234567890.snapshot')."
                ),
            ),
        ],
        pyivia_call=_apply_snapshot,
        confirmation_message=(
            "This will apply snapshot '{snapshot_id}' and restore the appliance to "
            "the state captured in that snapshot. All current configuration will be "
            "overwritten. This action cannot be undone. Do you want to proceed?"
        ),
    ),
    Operation(
        name="delete_snapshot",
        description="Delete a configuration snapshot stored on the appliance.",
        category="System / Configuration",
        tags=["snapshot", "backup", "delete", "configuration", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="snapshot_id",
                type="str",
                required=True,
                default=None,
                description=(
                    "ID of the snapshot to delete (e.g. 'ivia_10.0.0.0.1234567890.snapshot')."
                ),
            ),
        ],
        pyivia_call=_delete_snapshot,
        confirmation_message=(
            "This will permanently delete snapshot '{snapshot_id}'. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
    Operation(
        name="create_snapshot",
        description=(
            "Create a new configuration snapshot of the appliance's current configuration."
        ),
        category="System / Configuration",
        tags=["snapshot", "backup", "create", "configuration", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="comment",
                type="str",
                required=True,
                default=None,
                description="Comment to associate with the new snapshot.",
            ),
        ],
        pyivia_call=_create_snapshot,
        confirmation_message=(
            "This will create a new snapshot of the current appliance configuration with "
            "the comment '{comment}'. Do you want to proceed?"
        ),
    ),
    Operation(
        name="upload_snapshot",
        description=(
            "Upload an existing snapshot file from the MCP server host to the appliance. "
            "Requires --enable-local-file-operations <directory>. "
            "local_path must be a relative path within the configured local file directory."
        ),
        category="System / Configuration",
        tags=["snapshot", "backup", "upload", "configuration", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="local_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative path to the snapshot file on the MCP server host "
                    "(e.g. 'snapshots/ivia_10.0.0.0.1234567890.snapshot'). "
                    "Must be within the configured local file directory."
                ),
            ),
        ],
        pyivia_call=_upload_snapshot,
        confirmation_message=(
            "This will upload and register the snapshot from '{local_path}' on the appliance. "
            "Do you want to proceed?"
        ),
        requires_local_file_ops=True,
    ),
    # ---- Fixpacks ----
    Operation(
        name="rollback_fixpack",
        description=(
            "Roll back the most recently installed fixpack, reverting the appliance "
            "to its previous firmware state."
        ),
        category="System / Compliance",
        tags=["fixpack", "patch", "rollback", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_rollback_fixpack,
        confirmation_message=(
            "This will roll back the most recently installed fixpack. "
            "The appliance will revert to the previous firmware state. "
            "This action cannot be undone. Do you want to proceed?"
        ),
    ),
    Operation(
        name="install_fixpack",
        description=(
            "Install a fixpack from the MCP server host onto the appliance. "
            "Requires --enable-local-file-operations <directory>. "
            "local_path must be a relative path within the configured local file directory."
        ),
        category="System / Compliance",
        tags=["fixpack", "patch", "install", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="local_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative path to the fixpack file on the MCP server host "
                    "(e.g. 'fixpacks/ivia-10.0.0.0-IF001.fixpack'). "
                    "Must be within the configured local file directory."
                ),
            ),
        ],
        pyivia_call=_install_fixpack,
        confirmation_message=(
            "This will install the fixpack from '{local_path}' on the appliance. "
            "The appliance may restart after installation. Do you want to proceed?"
        ),
        requires_local_file_ops=True,
    ),
    # ---- SSL — certificate request ----
    Operation(
        name="create_ssl_cert_request",
        description=(
            "Create a certificate signing request (CSR) in an SSL keystore. "
            "The CSR can then be sent to a Certificate Authority for signing."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "csr", "request", "kdb", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="kdb",
                type="str",
                required=True,
                default=None,
                description="Name of the certificate database to create the CSR in.",
            ),
            OperationParam(
                name="label",
                type="str",
                required=True,
                default=None,
                description="Label to uniquely identify the new certificate request.",
            ),
            OperationParam(
                name="dn",
                type="str",
                required=True,
                default=None,
                description=(
                    "Distinguished name for the certificate (e.g. 'CN=myserver,O=MyOrg,C=US')."
                ),
            ),
            OperationParam(
                name="size",
                type="str | None",
                required=False,
                default=None,
                description="Key size in bits: '1024', '2048', or '4096' (optional).",
            ),
            OperationParam(
                name="signature_algorithm",
                type="str | None",
                required=False,
                default=None,
                description="Signature algorithm (optional, e.g. 'SHA256WithRSA').",
            ),
        ],
        pyivia_call=_create_ssl_cert_request,
        pending_changes=True,
        confirmation_message=(
            "This will create a certificate signing request '{label}' in keystore '{kdb}' "
            "with DN '{dn}'."
        ),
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
                type="bool | None",
                required=False,
                default=None,
                description="Set to True to recursively list sub-directories (optional)",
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
    # ---- Snapshot download ----
    Operation(
        name="download_snapshot",
        description=(
            "Download a snapshot from the appliance to a local path on the MCP server host. "
            "Requires --enable-local-file-operations <directory>. "
            "local_path must be a relative path within the configured local file directory."
        ),
        category="System / Configuration",
        tags=["snapshot", "backup", "download", "configuration", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="snapshot_id",
                type="str",
                required=True,
                default=None,
                description=(
                    "ID of the snapshot to download (e.g. 'ivia_10.0.0.0.1234567890.snapshot')."
                ),
            ),
            OperationParam(
                name="local_path",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative destination path on the MCP server host "
                    '(e.g. "snapshots/backup.snapshot"). '
                    "Must be within the configured local file directory. "
                    "Parent directories are created automatically."
                ),
            ),
        ],
        pyivia_call=_download_snapshot,
        requires_local_file_ops=True,
    ),
    # ---- SSL — import database ----
    Operation(
        name="import_ssl_database",
        description=(
            "Import an SSL certificate database (KDB keystore) from a KDB file and stash file "
            "on the MCP server host. Requires --enable-local-file-operations <directory>."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "keystore", "kdb", "import", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="kdb_file",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative path to the KDB or PKCS#12 keystore file on the MCP server host "
                    '(e.g. "certs/server.kdb"). Must be within the configured local file directory.'
                ),
            ),
            OperationParam(
                name="sth_file",
                type="str",
                required=True,
                default=None,
                description=(
                    "Relative path to the matching stash file on the MCP server host "
                    '(e.g. "certs/server.sth"). Must be within the configured local file directory.'
                ),
            ),
        ],
        pyivia_call=_import_ssl_database,
        pending_changes=True,
        confirmation_message=(
            "This will import the SSL certificate database from '{kdb_file}' and '{sth_file}' "
            "into the appliance."
        ),
        requires_local_file_ops=True,
    ),
    # ---- SSL personal certificates ----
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
        pending_changes=True,
        confirmation_message=(
            "This will import the personal certificate from '{local_path}' into keystore '{kdb_id}'."
        ),
        requires_local_file_ops=True,
    ),
    # ---- SSL signer certificates ----
    Operation(
        name="list_ssl_signer_certs",
        description=(
            "List all signer (CA/trust anchor) certificates in an SSL keystore. "
            "Returns names and details for all signer certificate entries."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "signer", "ca", "kdb", "list", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS) + [_KDB_ID_PARAM],
        pyivia_call=_list_ssl_signer_certs,
    ),
    Operation(
        name="import_ssl_signer_cert",
        description=(
            "Import a signer (CA/trust anchor) certificate from a local PEM file "
            "into an SSL keystore. Requires --enable-local-file-operations <directory>."
        ),
        category="System / SSL & Certificates",
        tags=["ssl", "certificate", "signer", "ca", "pem", "import", "kdb", "system"],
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
                    "Relative path to the PEM-encoded certificate file on the MCP server host "
                    '(e.g. "certs/ca.pem"). Must be within the configured local file directory.'
                ),
            ),
            OperationParam(
                name="label",
                type="str | None",
                required=False,
                default=None,
                description="Label (alias) to assign to the certificate in the keystore (optional).",
            ),
        ],
        pyivia_call=_import_ssl_signer_cert,
        pending_changes=True,
        confirmation_message=(
            "This will import the signer certificate from '{local_path}' into keystore '{kdb_id}'."
        ),
        requires_local_file_ops=True,
    ),
    # ---- Network interfaces ----
    Operation(
        name="create_network_interface",
        description=(
            "Create a new VLAN network interface on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="System / Network",
        tags=["network", "interface", "vlan", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description="Display name for the interface (optional).",
            ),
            OperationParam(
                name="label",
                type="str | None",
                required=False,
                default=None,
                description="System label for the interface (e.g. '1.1').",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Optional description for the interface.",
            ),
            OperationParam(
                name="enabled",
                type="bool",
                required=False,
                default=True,
                description="Whether the interface should be enabled. Defaults to True.",
            ),
            OperationParam(
                name="vlan_id",
                type="str | None",
                required=False,
                default=None,
                description="VLAN ID in range '0'..'4094' (optional).",
            ),
        ],
        pyivia_call=_create_network_interface,
        confirmation_message=(
            "This will create a new VLAN network interface on the appliance. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="update_network_interface",
        description=(
            "Update the configuration of an existing network interface, including IP addresses, "
            "DHCP settings, bonding, and VLAN ID. Only the supplied parameters are changed; "
            "all other settings keep their current values. A deploy is required."
        ),
        category="System / Network",
        tags=["network", "interface", "update", "ipv4", "ipv6", "dhcp", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="interface_uuid",
                type="str",
                required=True,
                default=None,
                description="UUID of the network interface to update.",
            ),
            OperationParam(
                name="name",
                type="str | None",
                required=False,
                default=None,
                description="New display name for the interface (optional).",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Updated description for the interface (optional).",
            ),
            OperationParam(
                name="enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Whether the interface should be enabled.",
            ),
            OperationParam(
                name="vlan_id",
                type="str | None",
                required=False,
                default=None,
                description="VLAN ID in range '0'..'4094' (optional).",
            ),
            OperationParam(
                name="bonding_mode",
                type="str | None",
                required=False,
                default=None,
                description=(
                    "Bonding mode: none|slave|balance-rr|active-backup|balance-xor|"
                    "broadcast|802.3ad|balance-tlb|balance-alb (optional)."
                ),
            ),
            OperationParam(
                name="bonded_to",
                type="str | None",
                required=False,
                default=None,
                description="UUID of the interface to bond to (only when bonding_mode='slave').",
            ),
            OperationParam(
                name="ipv4_address",
                type="str | None",
                required=False,
                default=None,
                description="Static IPv4 address (e.g. '192.168.1.10').",
            ),
            OperationParam(
                name="ipv4_mask_or_prefix",
                type="str | None",
                required=False,
                default=None,
                description="Subnet mask or prefix length (e.g. '255.255.255.0' or '24').",
            ),
            OperationParam(
                name="ipv4_allow_management",
                type="bool | None",
                required=False,
                default=None,
                description="Allow LMI management access on this IPv4 address.",
            ),
            OperationParam(
                name="ipv4_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable the static IPv4 address.",
            ),
            OperationParam(
                name="ipv4_dhcp_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable IPv4 DHCP on this interface.",
            ),
            OperationParam(
                name="ipv4_dhcp_allow_management",
                type="bool | None",
                required=False,
                default=None,
                description="Allow LMI management access on the DHCP-assigned address.",
            ),
            OperationParam(
                name="ipv4_dhcp_default_route",
                type="bool | None",
                required=False,
                default=None,
                description="Use the DHCP gateway as the default route.",
            ),
            OperationParam(
                name="ipv6_address",
                type="str | None",
                required=False,
                default=None,
                description="Static IPv6 address (optional).",
            ),
            OperationParam(
                name="ipv6_prefix_length",
                type="str | None",
                required=False,
                default=None,
                description="IPv6 prefix length in range '1'..'128' (optional).",
            ),
            OperationParam(
                name="ipv6_allow_management",
                type="bool | None",
                required=False,
                default=None,
                description="Allow LMI management access on this IPv6 address.",
            ),
            OperationParam(
                name="ipv6_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable the static IPv6 address.",
            ),
            OperationParam(
                name="ipv6_dhcp_enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Enable IPv6 DHCP on this interface.",
            ),
        ],
        pyivia_call=_update_network_interface,
        confirmation_message=(
            "This will update network interface '{interface_uuid}'. "
            "Parameters not supplied keep their current values. "
            "WARNING: changing IP addresses, DHCP, the enabled state or management access "
            "settings can make the appliance unreachable (lockout risk). "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_network_interface",
        description=(
            "Delete a VLAN network interface from the appliance. "
            "A deploy is required. This action cannot be undone."
        ),
        category="System / Network",
        tags=["network", "interface", "vlan", "delete", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="interface_uuid",
                type="str",
                required=True,
                default=None,
                description="UUID of the VLAN interface to delete.",
            ),
        ],
        pyivia_call=_delete_network_interface,
        confirmation_message=(
            "This will permanently delete network interface '{interface_uuid}'. "
            "A deploy will be required. This action cannot be undone. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Static routes ----
    Operation(
        name="create_static_route",
        description=(
            "Create a new static network route on the appliance. "
            "A deploy is required for the change to take effect."
        ),
        category="System / Network",
        tags=["route", "static", "network", "routing", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="Route destination address (IPv4, IPv6, or 'default').",
            ),
            OperationParam(
                name="mask_or_prefix",
                type="str | None",
                required=False,
                default=None,
                description="Subnet mask or prefix length (e.g. '255.255.255.0' or '24').",
            ),
            OperationParam(
                name="enabled",
                type="bool",
                required=False,
                default=True,
                description="Whether the route should be active.",
            ),
            OperationParam(
                name="gateway",
                type="str | None",
                required=False,
                default=None,
                description="Gateway IP address for this route (optional).",
            ),
            OperationParam(
                name="interface_uuid",
                type="str | None",
                required=False,
                default=None,
                description="UUID of the interface to bind this route to (optional).",
            ),
            OperationParam(
                name="metric",
                type="str | None",
                required=False,
                default=None,
                description="Route metric / priority as a whole number (optional).",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Optional description for the route.",
            ),
            OperationParam(
                name="table",
                type="str | None",
                required=False,
                default=None,
                description="Routing table: 'main' or the UUID of the address (optional).",
            ),
        ],
        pyivia_call=_create_static_route,
        confirmation_message=(
            "This will create a new static route to '{address}'. "
            "A deploy will be required for the change to take effect. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="update_static_route",
        description=(
            "Update an existing static network route on the appliance. Settings that are not "
            "supplied keep their current values."
            "A deploy is required for the change to take effect."
        ),
        category="System / Network",
        tags=["route", "static", "network", "routing", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="route_uuid",
                type="str",
                required=True,
                default=None,
                description="UUID of the static route to update.",
            ),
            OperationParam(
                name="address",
                type="str | None",
                required=False,
                default=None,
                description="New route destination address (IPv4, IPv6, or 'default').",
            ),
            OperationParam(
                name="mask_or_prefix",
                type="str | None",
                required=False,
                default=None,
                description="Subnet mask or prefix length (e.g. '255.255.255.0' or '24').",
            ),
            OperationParam(
                name="enabled",
                type="bool | None",
                required=False,
                default=None,
                description="Whether the route should be active.",
            ),
            OperationParam(
                name="gateway",
                type="str | None",
                required=False,
                default=None,
                description="Gateway IP address for this route (optional).",
            ),
            OperationParam(
                name="interface_uuid",
                type="str | None",
                required=False,
                default=None,
                description="UUID of the interface to bind this route to (optional).",
            ),
            OperationParam(
                name="metric",
                type="str | None",
                required=False,
                default=None,
                description="New route metric / priority as a whole number (optional).",
            ),
            OperationParam(
                name="comment",
                type="str | None",
                required=False,
                default=None,
                description="Updated description for the route (optional).",
            ),
            OperationParam(
                name="table",
                type="str | None",
                required=False,
                default=None,
                description="Routing table: 'main' or the UUID of the address (optional).",
            ),
        ],
        pyivia_call=_update_static_route,
        confirmation_message=(
            "This will update static route '{route_uuid}' with: address '{address}', "
            "mask or prefix '{mask_or_prefix}', gateway '{gateway}', interface "
            "'{interface_uuid}', enabled '{enabled}', metric '{metric}', table '{table}', "
            "comment '{comment}'. Settings shown as '(not supplied)' keep their current values. "
            "WARNING: an incorrect destination, gateway, interface or enabled state can "
            "redirect or drop traffic, including the management traffic used to reach this "
            "appliance, and can make it unreachable (lockout risk). "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Network general ----
    Operation(
        name="get_network_general",
        description=(
            "Retrieve the general network configuration including the appliance hostname "
            "and domain name."
        ),
        category="System / Network",
        tags=["network", "hostname", "general", "get", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS),
        pyivia_call=_get_network_general,
    ),
    Operation(
        name="update_hostname",
        description=(
            "Update the appliance hostname. A deploy is required for the change to take effect."
        ),
        category="System / Network",
        tags=["network", "hostname", "update", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="hostname",
                type="str",
                required=True,
                default=None,
                description="New fully-qualified hostname for the appliance (e.g. 'ivia.example.com').",
            ),
        ],
        pyivia_call=_update_hostname,
        confirmation_message=(
            "This will change the appliance hostname to '{hostname}'. "
            "WARNING: clients, certificates, cluster members and configuration that refer to "
            "the current hostname may stop working, and the appliance can become unreachable "
            "by name (lockout risk). "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    # ---- Hosts file ----
    Operation(
        name="get_hosts_file_record",
        description="Retrieve all hostnames associated with an IP address in the appliance hosts file.",
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "get", "system"],
        read_only=True,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="IP address to look up in the hosts file (e.g. '192.168.1.100').",
            ),
        ],
        pyivia_call=_get_hosts_file_record,
    ),
    Operation(
        name="create_hosts_file_record",
        description=(
            "Create a new hosts file entry mapping an IP address to one or more hostnames. "
            "A deploy is required."
        ),
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "create", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="IP address to add to the hosts file (e.g. '192.168.1.100').",
            ),
            OperationParam(
                name="hostnames",
                type="str",
                required=True,
                default=None,
                description=(
                    "Comma-separated list of hostnames to associate with this address "
                    "(e.g. 'server1.example.com,server1')."
                ),
            ),
        ],
        pyivia_call=_create_hosts_file_record,
        confirmation_message=(
            "This will create a new hosts file entry for '{address}' with hostnames '{hostnames}'. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="add_hostname_to_record",
        description=(
            "Add a hostname to an existing IP address entry in the appliance hosts file. "
            "A deploy is required."
        ),
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "hostname", "add", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="IP address of the hosts file record to update.",
            ),
            OperationParam(
                name="hostname",
                type="str",
                required=True,
                default=None,
                description="Hostname to add to the record (e.g. 'myhost.example.com').",
            ),
        ],
        pyivia_call=_add_hostname_to_record,
        confirmation_message=(
            "This will add hostname '{hostname}' to hosts file record '{address}'. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_hosts_file_record",
        description=(
            "Delete an entire IP address entry (and all its hostnames) from the appliance hosts file. "
            "A deploy is required. This action cannot be undone."
        ),
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "delete", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="IP address of the hosts file record to delete.",
            ),
        ],
        pyivia_call=_delete_hosts_file_record,
        confirmation_message=(
            "This will permanently delete the hosts file record for '{address}' and all its "
            "hostnames. A deploy will be required. This action cannot be undone. "
            "Do you want to proceed?"
        ),
        pending_changes=True,
    ),
    Operation(
        name="delete_hostname_from_record",
        description=(
            "Remove a single hostname from an IP address entry in the appliance hosts file. "
            "A deploy is required."
        ),
        category="System / Network",
        tags=["hosts", "dns", "network", "ip", "hostname", "delete", "system"],
        read_only=False,
        parameters=list(_AUTH_PARAMS)
        + [
            OperationParam(
                name="address",
                type="str",
                required=True,
                default=None,
                description="IP address of the hosts file record.",
            ),
            OperationParam(
                name="hostname",
                type="str",
                required=True,
                default=None,
                description="Hostname to remove from the record.",
            ),
        ],
        pyivia_call=_delete_hostname_from_record,
        confirmation_message=(
            "This will remove hostname '{hostname}' from hosts file record '{address}'. "
            "A deploy will be required. Do you want to proceed?"
        ),
        pending_changes=True,
    ),
]
