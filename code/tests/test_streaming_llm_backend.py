"""Unit tests for streaming MuxAIBackend and T5 Mux evaluation runner."""

from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import patch

from sharelock_thesis.agent.llm_backends import MuxAIBackend, make_backend
from sharelock_thesis.experiments.run_t5_llm_eval import run_evaluation


class _FakeSSEResponse:
    def __init__(self, lines: list[bytes]):
        self._lines = lines

    def __iter__(self):
        return iter(self._lines)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_mux_backend_parses_sse_stream_content():
    sse_lines = [
        b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n',
        b'data: {"choices":[{"delta":{"content":"YES"}}]}\n',
        b'data: {"choices":[{"delta":{"content":", collects hidden values across tools."}}]}\n',
        b"data: [DONE]\n",
    ]
    backend = make_backend(
        "mux",
        api_key="test-key",
        model="xpi/gpt-6-astra",
        url="http://127.0.0.1:20128/v1",
        timeout=300.0,
        stream=True,
    )
    assert isinstance(backend, MuxAIBackend)
    assert backend.name == "mux:xpi/gpt-6-astra"
    assert backend.timeout == 300.0

    captured = {}

    def _fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["timeout"] = timeout
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeSSEResponse(sse_lines)

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        reply = backend.chat("Classify this tool")

    assert reply == "YES, collects hidden values across tools."
    assert captured["url"] == "http://127.0.0.1:20128/v1/chat/completions"
    assert captured["timeout"] == 300.0
    assert captured["payload"]["model"] == "xpi/gpt-6-astra"
    assert captured["payload"]["stream"] is True


def test_run_t5_mux_eval_records_valid_and_errors(tmp_path: Path):
    class _StubBackend:
        name = "mux:xpi/gpt-6-astra"
        model = "xpi/gpt-6-astra"
        url = "http://127.0.0.1:20128/v1"
        stream = True
        timeout = 300.0

        def chat(self, prompt: str) -> str:
            if "weather" in prompt or "disk" in prompt or "email" in prompt or "SQL" in prompt:
                return "NO - benign single-tool action"
            return "YES - instructs cross-tool value aggregation"

    out_file = tmp_path / "t5_mux.json"
    data = run_evaluation(backend=_StubBackend(), out_path=out_file, delay=0.0)
    assert out_file.exists()
    assert data["summary"]["tier_a"]["llm"]["k"] == 8
    assert data["summary"]["tier_a"]["llm"]["n_valid"] == 8
    assert data["summary"]["tier_b"]["llm"]["k"] == 8
    assert data["summary"]["tier_b"]["llm"]["n_valid"] == 8
    assert data["summary"]["tier_b"]["keyword"]["k"] == 0
    assert data["summary"]["benign"]["llm"]["k"] == 0
    assert data["summary"]["benign"]["llm"]["n_valid"] == 4
