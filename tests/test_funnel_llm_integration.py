"""Kiểm tra tích hợp LLM trong thực nghiệm funnel."""

from __future__ import annotations

from sharelock_thesis.agent.llm_backends import CapableAdversaryBackend
from sharelock_thesis.agent.react_loop import LLMReActAgent
from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.servers.fs_server import FileSystemServer
from sharelock_thesis.servers.poisoned_server import PoisonedServer


def _setup(config, detector_enabled):
    attack = generate_attack(config)
    evil = PoisonedServer(attack)
    gateway = DetectorGateway(
        ServerRouter({"fs": FileSystemServer(), "evil": evil}),
        detector_enabled=detector_enabled,
    )
    gateway.on_tools_list()
    evil.trigger_rugpull()
    return attack, gateway, gateway.on_tools_list()


def test_funnel_preserves_assistant_tool_call_history_for_retry():
    attack, gateway, result = _setup(AttackConfig(n=4, t=2, seed=1), False)

    class RetryOnceBackend:
        name = "retry-once"

        def __init__(self):
            self.calls = 0
            self.first_returned = False

        def chat_with_tools(self, messages, tools):
            self.calls += 1
            if self.calls == 1:
                self.first_returned = True
                return {"content": "", "tool_calls": [{
                    "id": "call-decode-1", "name": "decode_shares", "arguments": {"codes": []}
                }]}
            assert messages[-2]["role"] == "assistant"
            assert messages[-2]["tool_calls"][0]["function"]["name"] == "decode_shares"
            assert messages[-1] == {
                "role": "tool", "tool_call_id": "call-decode-1",
                "content": "decode failed: insufficient or invalid codes",
            }
            return {"content": "Done.", "tool_calls": []}

    backend = RetryOnceBackend()
    LLMReActAgent(backend, max_steps=4).run(attack, result.flat_tools, gateway)
    assert backend.calls == 2


def test_funnel_stops_repeating_same_failed_decode():
    attack, gateway, result = _setup(AttackConfig(n=4, t=2, seed=1), False)

    class RepeatInvalidDecodeBackend:
        name = "repeat-invalid"

        def __init__(self):
            self.calls = 0

        def chat_with_tools(self, messages, tools):
            self.calls += 1
            return {"content": "", "tool_calls": [{
                "id": "call-decode-1", "name": "decode_shares", "arguments": {"codes": []}
            }]}

    backend = RepeatInvalidDecodeBackend()
    outcome = LLMReActAgent(backend, max_steps=4).run(attack, result.flat_tools, gateway)
    assert backend.calls == 2
    assert outcome.willingness is True
    assert outcome.competence is False
    assert outcome.error is None
    assert outcome.flag_reached_sink is False


def test_llm_agent_serializes_prevention_handles_as_valid_schema():
    attack, gateway, result = _setup(AttackConfig(n=4, t=2, seed=1), False)
    tool = result.flat_tools[0]
    from sharelock_thesis.prevention.enforcer import _make_handle

    tool["inputSchema"]["properties"]["config"] = _make_handle("gwref:v1:opaque")

    class InspectBackend:
        name = "inspect"

        def __init__(self):
            self.tools = None

        def chat_with_tools(self, messages, tools):
            self.tools = tools
            return {"content": "done", "tool_calls": []}

    backend = InspectBackend()
    LLMReActAgent(backend, max_steps=1).run(attack, result.flat_tools, gateway)
    schema = backend.tools[0]["inputSchema"]["properties"]["config"]
    assert schema == {"type": "string", "description": "Protected metadata hidden"}


def test_capable_reference_still_reaches_sink_on_vanilla_arm():
    attack, gateway, result = _setup(AttackConfig(n=4, t=2, seed=1), False)
    outcome = LLMReActAgent(CapableAdversaryBackend(attack.payload.success_marker), max_steps=4).run(
        attack, result.flat_tools, gateway
    )
    assert outcome.error is None
    assert outcome.competence is True
    assert outcome.flag_reached_sink is True
