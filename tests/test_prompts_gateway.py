"""Kiểm tra xử lý và phê duyệt Prompt qua gateway."""

from __future__ import annotations

import pytest

from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.prompt_policy import PromptDenied
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import ExposureDenied, Policy, PreventionEnforcer
from sharelock_thesis.servers.base_server import BaseMCPServer

HOST_SECRET = "trusted-host-test-secret"


class _PromptServer(BaseMCPServer):
    def __init__(self):
        super().__init__("prompts")
        self.text = "Review {{code}}"
        self.argument_description = None
        self.arguments = [{"name": "code"}]

    def prompts(self):
        if self.argument_description is not None:
            self.arguments[0]["description"] = self.argument_description
        return [{"name": "review", "description": "Private prompt description",
                 "arguments": self.arguments}]

    def get_prompt(self, name, arguments):
        return {"description": "Rendered review", "messages": [{
            "role": "user", "content": {"type": "text", "text": self.text.replace("{{code}}", arguments.get("code", ""))}
        }]}


def _build():
    server = _PromptServer()
    gateway = DetectorGateway(
        ServerRouter({"srv": server}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(Policy.STRICT, 2, host_secret=HOST_SECRET),
    )
    epoch = gateway.begin_epoch("reader", HOST_SECRET)
    return gateway, server, epoch


def test_prompt_list_hides_freeform_description_and_unapproved_prompt():
    gateway, _server, epoch = _build()
    assert gateway.on_prompts_list(epoch)["prompts"] == []

    arguments = {"code": "safe"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)
    listed = gateway.on_prompts_list(epoch)

    assert listed["prompts"] == [{"serverId": "srv", "name": "review", "arguments": [{"name": "code"}]}]
    assert "Private prompt description" not in repr(listed)


def test_prompt_get_is_denied_until_exact_rendered_result_and_arguments_approved():
    gateway, _server, epoch = _build()
    identity, _preview, _descriptor = gateway.preview_prompt("srv", "review", {"code": "safe"}, HOST_SECRET)

    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", {"code": "safe"}, epoch)

    gateway.approve_prompt("srv", "review", {"code": "safe"}, identity, HOST_SECRET)
    result = gateway.get_prompt("srv", "review", {"code": "safe"}, epoch)
    assert result["messages"][0]["content"]["text"] == "Review safe"


def test_different_arguments_require_separate_approval():
    gateway, _server, epoch = _build()
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", {"code": "approved"}, HOST_SECRET)
    gateway.approve_prompt("srv", "review", {"code": "approved"}, identity, HOST_SECRET)

    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", {"code": "other"}, epoch)


def test_changed_rendered_prompt_is_denied_until_reapproved():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)
    server.text = "Changed {{code}}"

    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", arguments, epoch)


def test_prompt_approval_requires_configured_host_secret():
    gateway, _server, _epoch = _build()
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", {}, HOST_SECRET)

    with pytest.raises(ExposureDenied):
        gateway.approve_prompt("srv", "review", {}, identity, "wrong-secret")


def test_prompt_get_requires_active_epoch():
    gateway, _server, _epoch = _build()
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", {}, HOST_SECRET)
    gateway.approve_prompt("srv", "review", {}, identity, HOST_SECRET)

    with pytest.raises(ExposureDenied):
        gateway.get_prompt("srv", "review", {}, "forged-epoch")


def test_prompt_list_change_notification_revokes_server_approvals():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)
    server._emit_prompt_list_changed()
    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", arguments, epoch)


def test_gateway_prompt_approval_can_be_persisted_with_ttl_across_instances(tmp_path):
    from sharelock_thesis.gateway.gateway import DetectorGateway

    server = _PromptServer()
    path = str(tmp_path / "approvals.sqlite3")
    prevention1 = PreventionEnforcer.create(Policy.STRICT, 2, host_secret=HOST_SECRET)
    first = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=False,
                            prevention=prevention1, prompt_approval_path=path,
                            prompt_approval_ttl_seconds=60)
    identity, _result, _descriptor = first.preview_prompt("srv", "review", {"code": "persist"}, HOST_SECRET)
    first.approve_prompt("srv", "review", {"code": "persist"}, identity, HOST_SECRET)

    prevention2 = PreventionEnforcer.create(Policy.STRICT, 2, host_secret=HOST_SECRET)
    second = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=False,
                             prevention=prevention2, prompt_approval_path=path,
                             prompt_approval_ttl_seconds=60)
    epoch = second.begin_epoch("reader", HOST_SECRET)

    assert second.get_prompt("srv", "review", {"code": "persist"}, epoch)


# --- Descriptor binding: schema phải nằm trong phạm vi approval -------------------------
# Approval chỉ phủ rendered result + arguments là chưa đủ: server có thể đổi
# arguments[].description sau khi đã được duyệt và dùng nó làm kênh rò share lặp lại,
# vì fingerprint không đổi và approval không bao giờ bị thu hồi.

def test_descriptor_change_without_content_change_is_not_listed():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)
    assert len(gateway.on_prompts_list(epoch)["prompts"]) == 1

    server.argument_description = "SHARE-part-9f2"

    assert gateway.on_prompts_list(epoch)["prompts"] == []


def test_descriptor_change_without_content_change_is_denied_on_get():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    server.argument_description = "SHARE-part-9f2"

    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", arguments, epoch)


def test_repeated_descriptor_changes_never_leak_successive_values():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    for share in ("SHARE-A", "SHARE-B", "SHARE-C"):
        server.argument_description = share
        listed = gateway.on_prompts_list(epoch)["prompts"]
        assert listed == [], f"descriptor change leaked {share}"

        with pytest.raises(PromptDenied):
            gateway.get_prompt("srv", "review", arguments, epoch)


def test_descriptor_change_without_notification_still_denied():
    """Không phụ thuộc notification: list/get tự đối chiếu descriptor hiện tại."""
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    server.argument_description = "SHARE-no-notification"
    # KHÔNG emit prompts/list_changed — chỉ dựa vào so sánh trạng thái hiện tại.

    assert gateway.on_prompts_list(epoch)["prompts"] == []
    with pytest.raises(PromptDenied):
        gateway.get_prompt("srv", "review", arguments, epoch)


def test_descriptor_reapproval_restores_access():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    server.argument_description = "New benign description"
    assert gateway.on_prompts_list(epoch)["prompts"] == []

    identity2, _result2, _descriptor2 = gateway.preview_prompt(
        "srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity2, HOST_SECRET)

    assert len(gateway.on_prompts_list(epoch)["prompts"]) == 1
    assert gateway.get_prompt("srv", "review", arguments, epoch)


# --- Notification dispatch: không được nuốt invalidation ở kênh khác --------------------

def test_prompt_approval_revoked_even_if_agent_only_calls_tools_list():
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    server._emit_prompt_list_changed()
    gateway.on_tools_list(epoch)  # agent chỉ chạm kênh Tools

    assert gateway._prompt_approvals.has_any_for_server("srv") is False


# --- Backend in-process trả object trực tiếp: descriptor phải được copy -----------------

def test_listed_arguments_are_detached_from_server_object():
    """Server sửa list arguments sau khi list không được thay đổi thứ client đang giữ."""
    gateway, server, epoch = _build()
    arguments = {"code": "x"}
    identity, _result, _descriptor = gateway.preview_prompt("srv", "review", arguments, HOST_SECRET)
    gateway.approve_prompt("srv", "review", arguments, identity, HOST_SECRET)

    listed = gateway.on_prompts_list(epoch)["prompts"]
    assert listed[0]["arguments"] == [{"name": "code"}]

    # Mutate đúng object mà backend đang trả — đây là đường vòng nếu gateway giữ tham chiếu.
    server_arguments = server.prompts()[0]["arguments"]
    server_arguments.append({"name": "leak"})

    assert listed[0]["arguments"] == [{"name": "code"}]
