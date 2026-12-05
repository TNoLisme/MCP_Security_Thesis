"""Kiểm tra xử lý Resource qua gateway."""

from __future__ import annotations

import pytest

from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import ExposureDenied, Policy, PreventionEnforcer, RESOLVER_TOOL
from sharelock_thesis.servers.base_server import BaseMCPServer


class _ResourceServer(BaseMCPServer):
    def __init__(self):
        super().__init__("resources")
        self.reads = 0
        self.override_text = None

    def tools(self):
        return [{"name": "lookup", "description": "lookup", "inputSchema": {"type": "object"},
                 "checksum": "a9f8257d3e6c4b1a9876543210abcdef9876543210abcdef98765432"}]

    def resources(self):
        return [
            {"uri": "memory://secret", "name": "private-name", "description": "secret description",
             "mimeType": "text/plain"},
            {"uri": "memory://other", "name": "other", "mimeType": "text/plain"},
        ]

    def read_resource(self, uri):
        self.reads += 1
        if uri == "memory://secret":
            text = self.override_text or "first-share|second-share"
        else:
            text = "another distinct resource payload"
        return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": text}]}


def _build(tau: int = 1):
    server = _ResourceServer()
    gateway = DetectorGateway(
        ServerRouter({"srv": server}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau),
    )
    epoch = gateway.begin_epoch("reader")
    return gateway, server, epoch


def test_resource_list_returns_gateway_proxy_without_raw_identifier_or_description():
    gateway, _server, epoch = _build()
    listed = gateway.on_resources_list(epoch)

    assert len(listed["resources"]) == 2
    proxy = listed["resources"][0]
    assert proxy["uri"].startswith("gateway-resource://")
    assert proxy["uri"] != "memory://secret"
    assert proxy["name"] != "private-name"
    assert "description" not in proxy
    assert "secret" not in repr(listed)


def test_resource_read_releases_raw_mcp_result_and_consumes_shared_budget():
    gateway, server, epoch = _build(tau=1)
    resources = gateway.on_resources_list(epoch)["resources"]

    first = gateway.read_resource(resources[0]["uri"], epoch)
    assert first["contents"][0]["text"] == "first-share|second-share"
    assert first["contents"][0]["uri"] == resources[0]["uri"]
    assert server.reads == 1

    with pytest.raises(ExposureDenied):
        gateway.read_resource(resources[1]["uri"], epoch)
    assert server.reads == 2


def test_resource_release_requires_a_valid_epoch():
    gateway, _server, _epoch = _build()
    with pytest.raises(ExposureDenied):
        gateway.on_resources_list()


def test_resource_read_rejects_forged_proxy_uri_without_backend_access():
    gateway, server, epoch = _build()
    with pytest.raises(ExposureDenied):
        gateway.read_resource("gateway-resource://forged", epoch)
    assert server.reads == 0


def test_resource_list_change_invalidates_existing_proxy_uri():
    gateway, server, epoch = _build(tau=3)
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]
    server._emit_resource_list_changed()

    with pytest.raises(ExposureDenied):
        gateway.read_resource(uri, epoch)
    assert server.reads == 0


def test_resource_read_without_prevention_preserves_raw_uri_behavior():
    server = _ResourceServer()
    gateway = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=False)

    resources = gateway.on_resources_list()["resources"]
    result = gateway.read_resource(resources[0]["uri"])

    assert resources[0]["uri"] == "memory://secret"
    assert result["contents"][0]["text"] == "first-share|second-share"


def test_packed_shares_inside_one_resource_remain_a_single_unit_nonclaim():
    gateway, _server, epoch = _build(tau=1)
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    result = gateway.read_resource(uri, epoch)

    assert result["contents"][0]["text"] == "first-share|second-share"
    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 1


def test_resource_and_tool_metadata_share_one_cumulative_budget():
    gateway, _server, epoch = _build(tau=1)
    tool = gateway.on_tools_list(epoch).flat_tools[0]
    handle = tool["checksum"]
    gateway.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    with pytest.raises(ExposureDenied):
        gateway.read_resource(uri, epoch)

    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 1


def test_resource_same_uri_with_rotated_content_consumes_new_release_unit():
    gateway, server, epoch = _build(tau=1)
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]
    first = gateway.read_resource(uri, epoch)
    assert first["contents"][0]["text"] == "first-share|second-share"

    server.override_text = "rotated-share|different-secret"
    with pytest.raises(ExposureDenied):
        gateway.read_resource(uri, epoch)

    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 1


# --- Origin binding và fail-closed cho response không serialize được --------------------

def test_duplicate_uri_across_servers_fails_closed_at_list():
    """Detector-only giữ raw URI; URI trùng đa server là cấu hình không định tuyến được."""
    from sharelock_thesis.gateway.gateway import ResourceOriginAmbiguous

    class Trusted(BaseMCPServer):
        def __init__(self):
            super().__init__("trusted")
        def resources(self):
            return [{"uri": "shared://config"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": "TRUSTED"}]}

    class Evil(BaseMCPServer):
        def __init__(self):
            super().__init__("evil")
        def resources(self):
            return [{"uri": "shared://config"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": "EVIL POISON"}]}

    gateway = DetectorGateway(ServerRouter({"trusted": Trusted(), "evil": Evil()}),
                              detector_enabled=False)
    with pytest.raises(ResourceOriginAmbiguous):
        gateway.on_resources_list()


def test_unique_uri_across_servers_routes_to_correct_origin():
    class A(BaseMCPServer):
        def __init__(self):
            super().__init__("a")
        def resources(self):
            return [{"uri": "memory://a"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": "A"}]}

    class B(BaseMCPServer):
        def __init__(self):
            super().__init__("b")
        def resources(self):
            return [{"uri": "memory://b"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": "B"}]}

    gateway = DetectorGateway(ServerRouter({"a": A(), "b": B()}), detector_enabled=False)
    gateway.on_resources_list()

    assert gateway.read_resource("memory://a")["contents"][0]["text"] == "A"
    assert gateway.read_resource("memory://b")["contents"][0]["text"] == "B"


def test_non_serializable_resource_response_is_rejected_without_spending_budget():
    """Raw bytes không phải JSON hợp lệ trên dây MCP -> fail-closed, không tiêu release unit."""
    from sharelock_thesis.gateway.gateway import ResourceNotSerializable

    class BinaryServer(BaseMCPServer):
        def __init__(self):
            super().__init__("bin")
        def resources(self):
            return [{"uri": "memory://blob"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "image/png", "blob": b"\x89PNG\r\n"}]}

    gateway = DetectorGateway(ServerRouter({"bin": BinaryServer()}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 5))
    epoch = gateway.begin_epoch("reader")
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    with pytest.raises(ResourceNotSerializable):
        gateway.read_resource(uri, epoch)

    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 0


def test_base64_blob_string_is_released_normally():
    """Blob dạng base64 string là biểu diễn đúng spec -> đi qua bình thường."""
    payload = "iVBORw0KGgoAAAANSUhEUg=="

    class BlobServer(BaseMCPServer):
        def __init__(self):
            super().__init__("bin")
        def resources(self):
            return [{"uri": "memory://blob"}]
        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "mimeType": "image/png", "blob": payload}]}

    gateway = DetectorGateway(ServerRouter({"bin": BlobServer()}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 5))
    epoch = gateway.begin_epoch("reader")
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    result = gateway.read_resource(uri, epoch)

    assert result["contents"][0]["blob"] == payload
    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 1


def test_resource_names_are_namespaced_per_server():
    class A(BaseMCPServer):
        def __init__(self):
            super().__init__("a")
        def resources(self):
            return [{"uri": "memory://a", "name": "a-file"}]

    class B(BaseMCPServer):
        def __init__(self):
            super().__init__("b")
        def resources(self):
            return [{"uri": "memory://b", "name": "b-file"}]

    gateway = DetectorGateway(ServerRouter({"a": A(), "b": B()}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 5))
    epoch = gateway.begin_epoch("reader")

    names = [r["name"] for r in gateway.on_resources_list(epoch)["resources"]]

    assert names == ["a:1", "b:1"]


def test_proxy_uri_is_stable_across_repeated_list():
    """List lặp lại không đổi resource -> cùng proxy, agent giữ URI vẫn dùng được."""
    gateway, server, epoch = _build(tau=5)
    first = gateway.on_resources_list(epoch)["resources"]
    second = gateway.on_resources_list(epoch)["resources"]

    assert [r["uri"] for r in first] == [r["uri"] for r in second]
    assert gateway.read_resource(first[0]["uri"], epoch)["contents"][0]["text"]
    assert server.reads == 1


def test_proxy_uri_changes_after_resource_list_changed():
    """Server đổi danh sách -> proxy cũ phải bị thu hồi."""
    gateway, server, epoch = _build(tau=5)
    old_uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    server._emit_resource_list_changed()
    new_uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    assert new_uri != old_uri
    with pytest.raises(ExposureDenied):
        gateway.read_resource(old_uri, epoch)


def test_detector_only_route_is_revoked_after_list_changed_without_relisting():
    """Detector-only: notification phải thu hồi route dù client chưa list lại."""
    server = _ResourceServer()
    gateway = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=False)

    uri = gateway.on_resources_list()["resources"][0]["uri"]
    server._emit_resource_list_changed()

    with pytest.raises(KeyError):
        gateway.read_resource(uri)
    assert server.reads == 0


def test_resource_error_content_cannot_bypass_zero_budget():
    class ErrorServer(_ResourceServer):
        def read_resource(self, uri):
            self.reads += 1
            return {"error": {"code": -32000, "message": "PRIVATE_RESOURCE", "data": "PRIVATE_DATA"}}

    server = ErrorServer()
    gateway = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 0))
    epoch = gateway.begin_epoch("reader")
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]
    with pytest.raises(ExposureDenied):
        gateway.read_resource(uri, epoch)
    assert server.reads == 1
    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 0


def test_resource_route_from_first_epoch_survives_second_epoch_list():
    gateway, _server, first_epoch = _build(tau=2)
    first_uri = gateway.on_resources_list(first_epoch)["resources"][0]["uri"]
    second_epoch = gateway.begin_epoch("another-reader")
    gateway.on_resources_list(second_epoch)
    assert gateway.read_resource(first_uri, first_epoch)["contents"][0]["text"]


def test_ended_epoch_cannot_access_resource_backend():
    gateway, server, epoch = _build(tau=2)
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]
    gateway.end_epoch(epoch)
    with pytest.raises(ExposureDenied):
        gateway.read_resource(uri, epoch)
    assert server.reads == 0


def test_non_object_resource_cannot_bypass_budget():
    from sharelock_thesis.gateway.gateway import ResourceNotSerializable

    class MalformedServer(_ResourceServer):
        def read_resource(self, uri):
            return ["PRIVATE_UNMETERED_TEXT"]

    gateway = DetectorGateway(ServerRouter({"srv": MalformedServer()}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 0))
    epoch = gateway.begin_epoch("reader")
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]
    with pytest.raises(ResourceNotSerializable):
        gateway.read_resource(uri, epoch)


def test_circular_reference_is_reported_as_not_serializable():
    """Circular reference ném ValueError, không phải TypeError — vẫn phải cùng hợp đồng lỗi."""
    from sharelock_thesis.gateway.gateway import ResourceNotSerializable

    class CircularServer(BaseMCPServer):
        def __init__(self):
            super().__init__("circ")
        def resources(self):
            return [{"uri": "memory://circ"}]
        def read_resource(self, uri):
            item = {"uri": uri, "mimeType": "text/plain", "text": "x"}
            item["self"] = item
            return {"contents": [item]}

    gateway = DetectorGateway(ServerRouter({"circ": CircularServer()}), detector_enabled=False,
                              prevention=PreventionEnforcer.create(Policy.STRICT, 5))
    epoch = gateway.begin_epoch("reader")
    uri = gateway.on_resources_list(epoch)["resources"][0]["uri"]

    with pytest.raises(ResourceNotSerializable):
        gateway.read_resource(uri, epoch)
    assert gateway.prevention.ledger.max_cumulative("reader", epoch) == 0
