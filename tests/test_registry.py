"""Unit tests for the IVIA operation registry."""

from __future__ import annotations

from ibm_verify_identity_access_mcp_server.tools.registry import (
    OPERATIONS,
    get_operation,
    list_categories,
)
from ibm_verify_identity_access_mcp_server.tools.registry._models import Operation, OperationParam

EXPECTED_OPERATION_NAMES = {
    # System (7)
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

    ro_cats = list_categories(read_only_only=True)
    assert "System / Status" in ro_cats
    assert "System / Pending Changes" in ro_cats
    assert "AAC / Mapping Rules" in ro_cats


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
    }
    state_modifying_ops = {
        "deploy_pending_changes",
        "revert_pending_changes",
        "update_mapping_rule",
        "delete_mapping_rule",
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
