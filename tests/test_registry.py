"""Unit tests for the IVIA operation registry."""

from __future__ import annotations

from ibm_verify_identity_access_mcp_server.tools.registry import (
    OPERATIONS,
    get_operation,
    list_categories,
)
from ibm_verify_identity_access_mcp_server.tools.registry._models import Operation, OperationParam

EXPECTED_OPERATION_NAMES = {
    # System status and pending changes (7)
    "lmi_status",
    "runtime_status",
    "ivia_version",
    "is_docker",
    "get_pending_changes",
    "deploy_pending_changes",
    "revert_pending_changes",
    # AAC (4)
    "list_mapping_rules",
    "get_mapping_rule",
    "update_mapping_rule",
    "delete_mapping_rule",
    # Web runtime (4)
    "web_runtime_status",
    "configure_web_runtime",
    "unconfigure_web_runtime",
    "get_runtime_configuration_file_entry",
    # Web instances (4)
    "list_instances",
    "restart_instance",
    "create_instance",
    "delete_instance",
    # System certificates and file downloads (6)
    "list_ssl_databases",
    "get_ssl_database",
    "get_ssl_personal_cert",
    "list_ssl_personal_certs",
    "import_ssl_personal_cert",
    "get_file_downloads_directory",
    "download_file",
    # Logging & diagnostics (7)
    "get_application_log",
    "clear_application_log",
    "delete_application_log",
    "set_runtime_tracing",
    "list_runtime_tracing_specs",
    "list_remote_syslog",
    "add_remote_syslog_server",
    "update_remote_syslog_policy",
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
    assert "System / Status" in all_cats
    assert "System / Pending Changes" in all_cats
    assert "AAC / Mapping Rules" in all_cats
    assert "WebSEAL / Reverse Proxy" in all_cats
    assert "System / SSL & Certificates" in all_cats
    assert "System / Configuration" in all_cats
    assert "Logging & Diagnostics" in all_cats

    ro_cats = list_categories(read_only_only=True)
    assert "System / Status" in ro_cats
    assert "System / Pending Changes" in ro_cats
    assert "AAC / Mapping Rules" in ro_cats
    assert "WebSEAL / Reverse Proxy" in ro_cats


def test_operation_safety_classifications() -> None:
    """Verify read_only and confirmation settings for operations."""
    read_only_ops = {
        "lmi_status",
        "runtime_status",
        "ivia_version",
        "is_docker",
        "get_pending_changes",
        "list_mapping_rules",
        "get_mapping_rule",
        "web_runtime_status",
        "get_runtime_configuration_file_entry",
        "list_instances",
        "list_ssl_databases",
        "get_ssl_database",
        "get_ssl_personal_cert",
        "list_ssl_personal_certs",
        "get_file_downloads_directory",
        "download_file",
        "get_application_log",
        "list_runtime_tracing_specs",
        "list_remote_syslog",
    }
    state_modifying_ops = {
        "deploy_pending_changes",
        "revert_pending_changes",
        "update_mapping_rule",
        "delete_mapping_rule",
        "configure_web_runtime",
        "unconfigure_web_runtime",
        "restart_instance",
        "create_instance",
        "delete_instance",
        "import_ssl_personal_cert",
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
    gated = {"download_file", "import_ssl_personal_cert"}
    for op in OPERATIONS:
        assert op.requires_local_file_ops is (op.name in gated), op.name
