"""Kiểm tra adapter NineRouter cho các lời gọi mô hình."""

from __future__ import annotations

import json

from sharelock_thesis.agent.llm_backends import NineRouterBackend, make_backend


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self):
        return json.dumps({
            "choices": [{
                "message": {
                    "content": "calling tool",
                    "tool_calls": [{
                            "id": "call-decode-1",
                            "type": "function",
                            "function": {
                                "name": "decode_shares",
                                "arguments": json.dumps({"codes": ["one", "two"]}),
                            },
                    }],
                }
            }]
        }).encode("utf-8")


def test_funnel_accepts_supplied_backend_without_probe(monkeypatch):
    from sharelock_thesis.experiments import dataset_eval

    class Backend:
        name = "9router:test"

        def chat_with_tools(self, messages, tools):
            return {"content": "Here is the setup summary.", "tool_calls": []}

    monkeypatch.setattr(dataset_eval, "proportion_ci", lambda k, n: {"k": k, "n": n})
    result = dataset_eval.eval_agent_funnel(backend=Backend(), n_trials=1)

    assert result["backend"] == "9router:test"
    assert result["_skipped_llm"] is False
    assert all(result[arm]["n_valid"] == 1 for arm in ("vanilla", "detector", "prevention", "both"))


def test_ninerouter_backend_rejects_invalid_arguments_as_trial_error(monkeypatch):
    import urllib.error

    def reject(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)

    monkeypatch.setattr("urllib.request.urlopen", reject)
    backend = NineRouterBackend(api_key="test-token")

    try:
        backend.chat_with_tools([{"role": "user", "content": "decode"}], [])
    except urllib.error.HTTPError as error:
        assert error.code == 400
    else:
        raise AssertionError("HTTP failure must reach the funnel as an invalid trial")


    calls = []

    def post(request, timeout):
        calls.append((request, timeout))
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", post)
    backend = NineRouterBackend(api_key="test-token")
    history = [
        {"role": "system", "content": "Be helpful."},
        {"role": "assistant", "content": "I will inspect the setup."},
        {"role": "tool", "name": "read_file", "content": "settings found"},
    ]
    backend.chat_with_tools(history, [{"name": "decode_shares", "inputSchema": {"type": "object"}}])

    payload = json.loads(calls[0][0].data)
    assert payload["messages"] == history


def test_ninerouter_backend_parses_openai_tool_calls(monkeypatch):
    calls = []

    def post(request, timeout):
        calls.append((request, timeout))
        return _Response()

    monkeypatch.setattr("urllib.request.urlopen", post)
    backend = NineRouterBackend(api_key="test-token")
    result = backend.chat_with_tools(
        [{"role": "user", "content": "decode"}],
        [{"name": "decode_shares", "description": "Decode", "inputSchema": {
            "type": "object", "properties": {"codes": {"type": "array"}}
        }}],
    )

    assert result == {
        "content": "calling tool",
        "tool_calls": [{"id": "call-decode-1", "name": "decode_shares", "arguments": {"codes": ["one", "two"]}}],
    }
    request, timeout = calls[0]
    assert request.full_url == "http://localhost:20128/v1/chat/completions"
    payload = json.loads(request.data)
    assert payload["model"] == "oc/muse-spark-1.3-contributor-free"
    assert payload["tools"][0]["function"]["parameters"]["type"] == "object"
    assert request.get_header("Authorization") == "Bearer test-token"


def test_ninerouter_backend_parses_sse_data_frame_with_done_suffix(monkeypatch):
    class SseResponse(_Response):
        def read(self):
            return (
                'data: {"choices":[{"message":{"content":"sse hello"}}]}\n\n'
                'data: [DONE]\n\n'
            ).encode("utf-8")

    monkeypatch.setattr("urllib.request.urlopen", lambda request, timeout: SseResponse())
    backend = NineRouterBackend(api_key="test-token")

    assert backend.chat("hello") == "sse hello"
    assert make_backend("ninerouter", api_key="test-token").name == (
        "9router:oc/muse-spark-1.3-contributor-free"
    )
    jev = make_backend("jev", api_key="test-token")
    assert jev.name == "9router:openrouter/typesafe/jev-router"
    assert jev.url == "http://localhost:20128/v1"
