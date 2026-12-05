"""Kiểm tra cách adapter NineRouter xử lý lỗi."""

from __future__ import annotations

import urllib.error

from sharelock_thesis.agent.llm_backends import NineRouterBackend


def test_ninerouter_backend_records_redacted_provider_errors(monkeypatch):
    secret = "top-secret-token"

    def fail(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)

    monkeypatch.setattr("urllib.request.urlopen", fail)
    backend = NineRouterBackend(api_key=secret)

    try:
        backend.chat_with_tools([], [])
    except urllib.error.HTTPError:
        pass
    else:
        raise AssertionError("provider error must propagate to caller")

    assert len(backend.errors) == 1
    assert "HTTPError" in backend.errors[0]
    assert "HTTP 400" in backend.errors[0]
    assert secret not in backend.errors[0]
