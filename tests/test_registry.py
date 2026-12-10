"""Unit tests for the IVIA operation registry."""

from __future__ import annotations

from ibm_verify_identity_access_mcp_server.tools.registry import (
    OPERATIONS,
    get_operation,
    list_categories,
)
from ibm_verify_identity_access_mcp_server.tools.registry._models import Operation, OperationParam

EXPECTED_OPERATION_NAMES = {
    # System / Status (4)
    "lmi_status",
    "runtime_status",
    "ivia_version",
    "is_docker",
    # System / Pending Changes (3)
    "get_pending_changes",
    "deploy_pending_changes",
    "revert_pending_changes",
    # System / Date & Time (2)
    "get_date_time",
    "update_date_time",
    # System / Network (17)
    "list_network_interfaces",
    "create_network_interface",
    "update_network_interface",
    "delete_network_interface",
    "list_static_routes",
    "create_static_route",
    "update_static_route",
    "get_dns",
    "update_dns",
    "get_network_general",
    "update_hostname",
    "list_hosts_file_records",
    "get_hosts_file_record",
    "create_hosts_file_record",
    "add_hostname_to_record",
    "delete_hosts_file_record",
    "delete_hostname_from_record",
    # System / Accounts (2)
    "list_lmi_users",
    "list_lmi_groups",
    # System / Compliance (5)
    "get_fips_mode",
    "list_fixpacks",
    "rollback_fixpack",
    "install_fixpack",
    "get_activated_modules",
    # System / Advanced Tuning (4)
    "list_advanced_tuning_parameters",
    "create_advanced_tuning_parameter",
    "update_advanced_tuning_parameter",
    "delete_advanced_tuning_parameter",
    # System / Configuration (11)
    "get_runtime_db",
    "list_extensions",
    "get_cluster",
    "list_snapshots",
    "apply_snapshot",
    "delete_snapshot",
    "create_snapshot",
    "upload_snapshot",
    "download_snapshot",
    "get_file_downloads_directory",
    "download_file",
    # System / SSL & Certificates (14)
    "list_ssl_databases",
    "get_ssl_database",
    "create_ssl_database",
    "import_ssl_database",
    "get_ssl_personal_cert",
    "list_ssl_personal_certs",
    "create_ssl_self_signed_cert",
    "create_ssl_cert_request",
    "import_ssl_personal_cert",
    "get_ssl_signer_cert",
    "list_ssl_signer_certs",
    "load_ssl_signer_cert",
    "import_ssl_signer_cert",
    "delete_ssl_signer_cert",
    # WebSEAL / Reverse Proxy (8)
    "web_runtime_status",
    "configure_web_runtime",
    "unconfigure_web_runtime",
    "get_runtime_configuration_file_entry",
    "list_instances",
    "restart_instance",
    "create_instance",
    "delete_instance",
    # Logging & Diagnostics (8)
    "get_application_log",
    "clear_application_log",
    "delete_application_log",
    "set_runtime_tracing",
    "list_runtime_tracing_specs",
    "list_remote_syslog",
    "add_remote_syslog_server",
    "update_remote_syslog_policy",
    # AAC / Mapping Rules (5)
    "list_mapping_rules",
    "get_mapping_rule",
    "create_mapping_rule",
    "update_mapping_rule",
    "delete_mapping_rule",
    # AAC / Runtime (2)
    "list_runtime_parameters",
    "set_runtime_parameter",
    # AAC / Configuration (2)
    "list_advanced_config_properties",
    "update_advanced_config_property",
    # AAC / Authentication (13)
    "list_authn_mechanism_types",
    "get_authn_mechanism_type",
    "list_authn_mechanisms",
    "get_authn_mechanism",
    "create_authn_mechanism",
    "update_authn_mechanism",
    "delete_authn_mechanism",
    "list_authn_policies",
    "get_authn_policy",
    "create_authn_policy",
    "update_authn_policy",
    "delete_authn_policy",
    "enable_disable_all_authn_policies",
    # AAC / Access Control (5)
    "list_access_policies",
    "list_access_policy_sets",
    "get_access_policy_set",
    "list_access_resources",
    "list_access_obligations",
    # AAC / API Protection (6)
    "list_api_protection_definitions",
    "list_api_protection_clients",
    "get_valid_grant_types",
    "create_api_protection_client",
    "create_api_protection_definition",
    "update_api_protection_definition",
    # AAC / Attributes (3)
    "list_attributes",
    "get_attribute",
    "list_attribute_matchers",
    # AAC / FIDO2 (18)
    "list_fido2_relying_parties",
    "get_fido2_relying_party",
    "create_fido2_relying_party",
    "update_fido2_relying_party",
    "delete_fido2_relying_party",
    "list_fido2_metadata",
    "get_fido2_metadata",
    "delete_fido2_metadata",
    "list_fido2_mediators",
    "get_fido2_mediator",
    "delete_fido2_mediator",
    "list_fido2_metadata_services",
    "get_fido2_metadata_service",
    "create_fido2_metadata_service",
    "update_fido2_metadata_service",
    "delete_fido2_metadata_service",
    "list_fido2_registrations",
    "get_fido2_registration",
    # AAC / PIPs (2)
    "list_pips",
    "get_pip",
    # AAC / Push Notifications (2)
    "list_push_notification_providers",
    "get_push_notification_provider",
    # AAC / Risk (2)
    "list_risk_profiles",
    "get_risk_profile",
    # AAC / SCIM (3)
    "get_scim_config",
    "get_scim_schema",
    "get_scim_general_config",
    # AAC / Server Connections (13)
    "list_all_server_connections",
    "list_jdbc_server_connections",
    "list_web_service_server_connections",
    "list_ldap_server_connections",
    "list_smtp_server_connections",
    "list_ci_server_connections",
    "list_runtime_server_connections",
    "create_ldap_server_connection",
    "create_smtp_server_connection",
    "create_ci_server_connection",
    "create_web_service_server_connection",
    "create_jdbc_server_connection",
    "create_runtime_server_connection",
    # AAC / Template Files (2)
    "get_template_files_directory",
    "get_template_file",
}


def test_registry_operation_count() -> None:
    """Verify registry contains exactly the expected set of operations."""
    assert len(OPERATIONS) == len(EXPECTED_OPERATION_NAMES)
    actual_names = {op.name for op in OPERATIONS}
    assert actual_names == EXPECTED_OPERATION_NAMES


def test_registry_unique_names() -> None:
    """Ensure all operation names in the registry are unique."""
    names = [op.name for op in OPERATIONS]
    assert len(names) == len(set(names))


def test_get_operation_found() -> None:
    """Verify get_operation successfully looks up known operations."""
    for name in EXPECTED_OPERATION_NAMES:
        op = get_operation(name)
        assert op is not None
        assert op.name == name
        assert callable(op.pyivia_call)
        assert isinstance(op.parameters, list)
        assert all(isinstance(p, OperationParam) for p in op.parameters)


def test_get_operation_not_found() -> None:
    """Verify get_operation returns None for non-existent operations."""
    assert get_operation("non_existent_op") is None
    assert get_operation("") is None


def test_list_categories() -> None:
    """Verify category listing for all operations and read-only subset."""
    all_cats = list_categories(read_only_only=False)
    expected_categories = {
        "System / Status",
        "System / Pending Changes",
        "System / Date & Time",
        "System / Network",
        "System / Accounts",
        "System / Compliance",
        "System / Configuration",
        "System / Advanced Tuning",
        "System / SSL & Certificates",
        "WebSEAL / Reverse Proxy",
        "AAC / Mapping Rules",
        "Logging & Diagnostics",
    }
    assert expected_categories.issubset(set(all_cats))

    ro_cats = list_categories(read_only_only=True)
    assert "System / Status" in ro_cats
    assert "System / Pending Changes" in ro_cats
    assert "AAC / Mapping Rules" in ro_cats
    assert "WebSEAL / Reverse Proxy" in ro_cats
    assert "System / Date & Time" in ro_cats
    assert "System / Network" in ro_cats


def test_operation_safety_classifications() -> None:
    """Verify read_only and confirmation settings for operations."""
    read_only_ops = {
        "lmi_status",
        "runtime_status",
        "ivia_version",
        "is_docker",
        "get_pending_changes",
        "get_date_time",
        "list_network_interfaces",
        "list_lmi_users",
        "list_lmi_groups",
        "get_fips_mode",
        "list_fixpacks",
        "list_hosts_file_records",
        "get_activated_modules",
        "get_runtime_db",
        "list_extensions",
        "get_dns",
        "get_cluster",
        "list_advanced_tuning_parameters",
        "list_static_routes",
        "list_ssl_databases",
        "get_ssl_database",
        "get_ssl_personal_cert",
        "get_ssl_signer_cert",
        "list_snapshots",
        "get_file_downloads_directory",
        "download_file",
        "download_snapshot",
        "list_ssl_personal_certs",
        "list_ssl_signer_certs",
        "get_network_general",
        "get_hosts_file_record",
        "list_mapping_rules",
        "get_mapping_rule",
        "web_runtime_status",
        "get_runtime_configuration_file_entry",
        "list_instances",
        "get_application_log",
        "list_runtime_tracing_specs",
        "list_remote_syslog",
    }
    state_modifying_ops = {
        "deploy_pending_changes",
        "revert_pending_changes",
        "update_date_time",
        "update_dns",
        "create_advanced_tuning_parameter",
        "update_advanced_tuning_parameter",
        "delete_advanced_tuning_parameter",
        "load_ssl_signer_cert",
        "delete_ssl_signer_cert",
        "create_ssl_database",
        "create_ssl_self_signed_cert",
        "apply_snapshot",
        "delete_snapshot",
        "create_snapshot",
        "upload_snapshot",
        "rollback_fixpack",
        "install_fixpack",
        "create_ssl_cert_request",
        "import_ssl_database",
        "import_ssl_personal_cert",
        "import_ssl_signer_cert",
        "create_network_interface",
        "update_network_interface",
        "delete_network_interface",
        "create_static_route",
        "update_static_route",
        "update_hostname",
        "create_hosts_file_record",
        "add_hostname_to_record",
        "delete_hosts_file_record",
        "delete_hostname_from_record",
        "create_mapping_rule",
        "update_mapping_rule",
        "delete_mapping_rule",
        "configure_web_runtime",
        "unconfigure_web_runtime",
        "restart_instance",
        "create_instance",
        "delete_instance",
        "clear_application_log",
        "delete_application_log",
        "set_runtime_tracing",
        "add_remote_syslog_server",
        "update_remote_syslog_policy",
    }

    for name in read_only_ops:
        op = get_operation(name)
        assert isinstance(op, Operation)
        assert op.read_only is True

    for name in state_modifying_ops:
        op = get_operation(name)
        assert isinstance(op, Operation)
        assert op.read_only is False
        assert op.confirmation_message is not None


def test_local_file_operations_are_gated() -> None:
    """Operations that touch the local filesystem must require the local-file flag."""
    gated = {
        "download_file",
        "download_snapshot",
        "import_ssl_database",
        "import_ssl_personal_cert",
        "import_ssl_signer_cert",
        "upload_snapshot",
        "install_fixpack",
    }
    for op in OPERATIONS:
        assert op.requires_local_file_ops is (op.name in gated), op.name


def test_create_fido2_relying_party_required_params() -> None:
    """Verify required parameter declarations for create_fido2_relying_party."""
    op = get_operation("create_fido2_relying_party")
    assert isinstance(op, Operation)
    required_names = {
        p.name for p in op.parameters if p.required and p.name not in {"host", "password"}
    }
    # Determined by the smoke test (smoketest_fido_rp.sh): the appliance rejects a request
    # without these.
    assert required_names == {
        "name",
        "rp_id",
        "origins",
        "relying_party_impersonation_group",
        "attestation_statement_types",
        "attestation_statement_formats",
        "attestation_public_key_algorithms",
        "attestation_android_safetynet_max_age",
        "attestation_android_safetynet_clock_skew",
    }


def test_update_fido2_relying_party_required_params() -> None:
    """Verify required parameter declarations for update_fido2_relying_party."""
    op = get_operation("update_fido2_relying_party")
    assert isinstance(op, Operation)
    required_names = {
        p.name for p in op.parameters if p.required and p.name not in {"host", "password"}
    }
    # Determined by the smoke test (smoketest_update_fido2_relying_party_params.sh): the
    # appliance rejects an update without these (the update replaces the whole resource).
    assert required_names == {
        "id",
        "name",
        "rp_id",
        "origins",
        "relying_party_impersonation_group",
        "attestation_statement_types",
        "attestation_statement_formats",
        "attestation_public_key_algorithms",
        "attestation_android_safety_net_max_age",
        "attestation_android_safetynet_clock_skew",
    }
