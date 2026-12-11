"""Tests for URL path-segment validation and SSL pending-changes flags."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.registry import (
    aac,
    get_operation,
    system,
    web,
)
from ibm_verify_identity_access_mcp_server.tools.registry import (
    logging as logging_registry,
)
from ibm_verify_identity_access_mcp_server.tools.utils import (
    validate_path_segment,
    validate_remote_path,
)

# ---------------------------------------------------------------------------
# validate_path_segment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["abc", "ivia_11.0.1.snapshot", "0a1b2c3d-1111-2222-3333-444455556666", "10.0.0.1", "my kdb"],
)
def test_segment_accepted(value: str) -> None:
    assert validate_path_segment(value, "x") == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        ".",
        "..",
        "../other",
        "a/b",
        "a\\b",
        "a?b",
        "a#b",
        "a\nb",
        "a\x00b",
        "%2e%2e",
        "a%2Fb",
    ],
)
def test_segment_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="my_param"):
        validate_path_segment(value, "my_param")


def test_segment_rejects_non_string() -> None:
    with pytest.raises(ValueError, match="my_param"):
        validate_path_segment(None, "my_param")  # type: ignore[arg-type]


def test_remote_path_error_uses_param_name() -> None:
    with pytest.raises(ValueError, match="path must not be empty"):
        validate_remote_path("", "path")


# ---------------------------------------------------------------------------
# Wrappers reject unsafe identifiers before contacting pyivia
# ---------------------------------------------------------------------------

BAD = "../other"

# (wrapper, kwargs with exactly one unsafe identifier)
_CASES: list[tuple[Any, dict[str, Any]]] = [
    (system._update_advanced_tuning_parameter, {"atp_id": BAD, "key": "k", "value": "v"}),
    (system._delete_advanced_tuning_parameter, {"atp_id": BAD}),
    (system._update_static_route, {"route_uuid": BAD}),
    (system._update_network_interface, {"interface_uuid": BAD}),
    (system._delete_network_interface, {"interface_uuid": BAD}),
    (system._get_hosts_file_record, {"address": BAD}),
    (system._add_hostname_to_record, {"address": BAD, "hostname": "h"}),
    (system._delete_hosts_file_record, {"address": BAD}),
    (system._delete_hostname_from_record, {"address": "1.2.3.4", "hostname": BAD}),
    (system._get_ssl_database, {"kdb_id": BAD}),
    (system._get_ssl_personal_cert, {"kdb_id": BAD}),
    (system._get_ssl_personal_cert, {"kdb_id": "k", "label": BAD}),
    (system._list_ssl_personal_certs, {"kdb_id": BAD}),
    (system._get_ssl_signer_cert, {"kdb_id": BAD}),
    (system._get_ssl_signer_cert, {"kdb_id": "k", "label": BAD}),
    (system._list_ssl_signer_certs, {"kdb_id": BAD}),
    (system._load_ssl_signer_cert, {"kdb_id": BAD, "server": "s", "port": "443"}),
    (system._delete_ssl_signer_cert, {"kdb_id": BAD, "label": "l"}),
    (system._delete_ssl_signer_cert, {"kdb_id": "k", "label": BAD}),
    (system._create_ssl_self_signed_cert, {"kdb": BAD, "label": "l", "dn": "CN=x", "expire": "1"}),
    (system._create_ssl_cert_request, {"kdb": BAD, "label": "l", "dn": "CN=x"}),
    (system._apply_snapshot, {"snapshot_id": BAD}),
    (system._delete_snapshot, {"snapshot_id": BAD}),
    (system._download_snapshot, {"snapshot_id": BAD, "local_path": "a.snapshot"}),
    (system._get_file_downloads_directory, {"path": BAD}),
    (aac._set_runtime_parameter, {"parameter": BAD, "value": "v"}),
    (aac._update_advanced_config_property, {"property_id": BAD, "value": "v"}),
    (aac._get_mapping_rule, {"rule_id": BAD}),
    (aac._update_mapping_rule, {"rule_id": BAD, "content": "x"}),
    (aac._delete_mapping_rule, {"rule_id": BAD}),
    (aac._get_authn_mechanism, {"mechanism_id": BAD}),
    (aac._update_authn_mechanism, {"mechanism_id": BAD}),
    (aac._delete_authn_mechanism, {"mechanism_id": BAD}),
    (aac._get_authn_mechanism_type, {"type_id": BAD}),
    (aac._get_authn_policy, {"policy_id": BAD}),
    (aac._update_authn_policy, {"policy_id": BAD}),
    (aac._delete_authn_policy, {"policy_id": BAD}),
    (aac._get_access_policy_set, {"set_id": BAD}),
    (aac._update_api_protection_definition, {"definition_id": BAD}),
    (aac._get_attribute, {"attribute_id": BAD}),
    (aac._get_fido2_relying_party, {"id": BAD}),
    (aac._get_fido2_metadata, {"metadata_id": BAD}),
    (aac._get_fido2_mediator, {"mediator_id": BAD}),
    (aac._get_fido2_metadata_service, {"mds_id": BAD}),
    (aac._update_fido2_relying_party, {"id": BAD}),
    (aac._delete_fido2_relying_party, {"id": BAD}),
    (aac._delete_fido2_metadata, {"metadata_id": BAD}),
    (aac._delete_fido2_mediator, {"mediator_id": BAD}),
    (aac._update_fido2_metadata_service, {"mds_id": BAD}),
    (aac._delete_fido2_metadata_service, {"mds_id": BAD}),
    (aac._list_fido2_registrations, {"fido2_username": BAD}),
    (aac._list_fido2_registrations, {"credential_id": BAD}),
    (aac._get_fido2_registration, {"credential_id": BAD}),
    (aac._get_pip, {"pip_id": BAD}),
    (aac._get_push_notification_provider, {"pnr_id": BAD}),
    (aac._get_risk_profile, {"profile_id": BAD}),
    (aac._get_scim_schema, {"schema_name": BAD}),
    (aac._get_template_files_directory, {"path": BAD}),
    (aac._get_template_file, {"path": BAD, "file_name": "f"}),
    (aac._get_template_file, {"path": "p", "file_name": BAD}),
    (web._restart_instance, {"webseal_id": BAD}),
    (web._delete_instance, {"webseal_id": BAD, "admin_id": "a", "admin_pwd": "p"}),
    (web._get_runtime_configuration_file_entry, {"resource": BAD, "stanza": "s"}),
    (web._get_runtime_configuration_file_entry, {"resource": "r", "stanza": BAD}),
    (web._get_runtime_configuration_file_entry, {"resource": "r", "stanza": "s", "entry": BAD}),
    (logging_registry._get_application_log, {"path": BAD}),
    (logging_registry._clear_application_log, {"path": BAD}),
    (logging_registry._delete_application_log, {"path": BAD}),
    (logging_registry._update_remote_syslog_policy, {"uuid": BAD}),
]


@pytest.mark.parametrize(
    ("wrapper", "kwargs"), _CASES, ids=[f"{w.__name__}-{i}" for i, (w, _) in enumerate(_CASES)]
)
def test_wrapper_rejects_unsafe_identifier(wrapper: Any, kwargs: dict[str, Any]) -> None:
    factory = MagicMock()
    _config.set_local_file_dir(None)
    with pytest.raises(ValueError):
        wrapper(factory, **kwargs)
    # Only the bare accessor calls are allowed; no manager method may have been invoked.
    accessors = {
        "get_system_settings",
        "get_web_settings",
        "get_access_control",
        "get_analysis_diagnostics",
    }
    assert all(call[0] in accessors for call in factory.mock_calls), factory.mock_calls


def test_snapshot_download_rejects_unsafe_id_before_creating_directories(tmp_path: Any) -> None:
    _config.set_local_file_dir(str(tmp_path.resolve()))
    try:
        with pytest.raises(ValueError):
            system._download_snapshot(MagicMock(), snapshot_id=BAD, local_path="sub/dir/a.snapshot")
    finally:
        _config.set_local_file_dir(None)
    assert not (tmp_path / "sub").exists()


def test_apply_snapshot_posts_with_wildcard_accept() -> None:
    # The appliance answers 404 to Accept: application/json (pyivia's Snapshot.apply), so the
    # wrapper must call the client directly with Accept: */*.
    factory = MagicMock()
    client = factory.get_system_settings().snapshot._client
    client.post.return_value.status_code = 204
    resp = system._apply_snapshot(factory, snapshot_id="ivia_11.0.1.snapshot")
    client.post.assert_called_once_with("/snapshots/apply/ivia_11.0.1.snapshot", accept_type="*/*")
    assert resp.success is True


def test_apply_snapshot_reports_failure_status() -> None:
    factory = MagicMock()
    client = factory.get_system_settings().snapshot._client
    client.post.return_value.status_code = 400
    assert system._apply_snapshot(factory, snapshot_id="abc").success is False


def _upload_snapshot_with_reply(tmp_path: Any, status: int, body: str) -> tuple[Any, MagicMock]:
    (tmp_path / "a.snapshot").write_bytes(b"zip")
    factory = MagicMock()
    client = factory.get_system_settings().snapshot._client
    client.post_file.return_value.status_code = status
    client.post_file.return_value.data = body
    _config.set_local_file_dir(str(tmp_path.resolve()))
    try:
        return system._upload_snapshot(factory, local_path="a.snapshot"), client
    finally:
        _config.set_local_file_dir(None)


def test_upload_snapshot_success_parses_textarea_reply(tmp_path: Any) -> None:
    # The appliance replies 200 text/html with the JSON wrapped in <textarea>, and rejects
    # Accept: application/json with a 500, so the wrapper must send Accept: */*.
    resp, client = _upload_snapshot_with_reply(
        tmp_path, 200, '<textarea>{"result":"success","status":201}</textarea>'
    )
    assert resp.success is True
    assert resp.json == {"result": "success", "status": 201}
    assert client.post_file.call_args.args == ("/snapshots",)
    assert client.post_file.call_args.kwargs["accept_type"] == "*/*"


def test_upload_snapshot_error_reply_is_a_failure(tmp_path: Any) -> None:
    body = '<textarea>{"result":"error","msg":"value already exists.","status":400}</textarea>'
    resp, _ = _upload_snapshot_with_reply(tmp_path, 200, body)
    assert resp.success is False
    assert "value already exists" in resp.data


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, '{"message":"Failed to create snapshot file."}'), (200, "not a textarea reply")],
)
def test_upload_snapshot_unexpected_reply_is_a_failure(
    tmp_path: Any, status: int, body: str
) -> None:
    resp, _ = _upload_snapshot_with_reply(tmp_path, status, body)
    assert resp.success is False


def test_file_downloads_directory_allows_root_and_subdirectory() -> None:
    factory = MagicMock()
    system._get_file_downloads_directory(factory, path="")
    system._get_file_downloads_directory(factory, path="ssl/")
    system._get_file_downloads_directory(factory, path="ssl")
    calls = factory.get_system_settings().file_downloads.get_directory.call_args_list
    assert [c.args[0] for c in calls] == ["", "ssl", "ssl"]


def test_template_files_directory_allows_root_and_subdirectory() -> None:
    factory = MagicMock()
    aac._get_template_files_directory(factory, path="")
    aac._get_template_files_directory(factory, path="authsvc/")
    aac._get_template_files_directory(factory, path="authsvc")
    calls = factory.get_access_control().template_files.get_directory.call_args_list
    assert [c.args[0] for c in calls] == ["", "authsvc", "authsvc"]


# ---------------------------------------------------------------------------
# SSL write operations stage changes that need a deploy
# ---------------------------------------------------------------------------

_SSL_WRITE_OPS = [
    "load_ssl_signer_cert",
    "delete_ssl_signer_cert",
    "create_ssl_database",
    "create_ssl_self_signed_cert",
    "create_ssl_cert_request",
    "import_ssl_database",
    "import_ssl_personal_cert",
    "import_ssl_signer_cert",
]


@pytest.mark.parametrize("name", _SSL_WRITE_OPS)
def test_ssl_write_operations_flag_pending_changes(name: str) -> None:
    op = get_operation(name)
    assert op is not None
    assert not op.read_only
    assert op.pending_changes is True


def test_ssl_read_operations_do_not_flag_pending_changes() -> None:
    for name in ("list_ssl_databases", "get_ssl_database", "list_ssl_signer_certs"):
        op = get_operation(name)
        assert op is not None
        assert op.pending_changes is False
