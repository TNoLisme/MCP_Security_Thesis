"""LLM backend — model cục bộ qua Ollama, không dùng API trả phí.

`LLMBackend` Protocol: chat(prompt) -> str, và chat_with_tools(messages, tools) cho
vòng ReAct function-calling. Ba hiện thực:
  - OllamaBackend: gọi HTTP localhost:11434 tới model đã cài (mặc định qwen2.5:3b).
  - SimulateBackend: agent tất định (không model) — dùng test pipeline chi phí 0.
  - (API backend chỉ thêm nếu về sau có key — không bắt buộc.)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import urllib.error
import urllib.request
from typing import Protocol, runtime_checkable

# Tự động nạp cấu hình từ .env nếu có
try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

# Fallback nạp .env thủ công nếu dotenv chưa nạp
for _env_path in (Path(".env"), Path("../.env"), Path(__file__).resolve().parents[3] / ".env"):
    if _env_path.exists():
        try:
            for _line in _env_path.read_text(encoding="utf-8").splitlines():
                _line = _line.strip()
                if _line and not _line.startswith("#") and "=" in _line:
                    _k, _v = _line.split("=", 1)
                    _k = _k.strip()
                    if _k not in os.environ:
                        os.environ[_k] = _v.strip().strip("\"'")
        except Exception:
            pass
        break

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
NINEROUTER_URL = os.getenv("NINEROUTER_URL", "http://localhost:20128/v1")
NINEROUTER_MODEL = os.getenv("NINEROUTER_MODEL", "oc/muse-spark-1.3-contributor-free")
JEV_MODEL = os.getenv("JEV_MODEL", "openrouter/typesafe/jev-router")
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "120.0"))


@runtime_checkable
class LLMBackend(Protocol):
    name: str

    def chat(self, prompt: str) -> str: ...

    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> dict:
        """Trả {'content': str, 'tool_calls': [{'name','arguments'}]}."""
        ...


class NineRouterBackend:
    """OpenAI-compatible backend for a locally configured 9Router gateway."""

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 url: str | None = None, timeout: float | None = None):
        if url is None:
            url = os.getenv("NINEROUTER_URL", NINEROUTER_URL)
        if model is None:
            model = os.getenv("NINEROUTER_MODEL", NINEROUTER_MODEL)
        if timeout is None:
            timeout = LLM_TIMEOUT
        if not api_key:
            api_key = os.getenv("NINEROUTER_API_KEY", "")
        if not api_key:
            for cfg_path in (
                os.path.expanduser("~/.claude/9router.json"),
                r"D:\work\Xgame\.claude\9router.json",
            ):
                if os.path.exists(cfg_path):
                    try:
                        with open(cfg_path, "r", encoding="utf-8") as f:
                            cfg = json.load(f)
                            api_key = (
                                cfg.get("env", {}).get("ANTHROPIC_AUTH_TOKEN")
                                or cfg.get("ANTHROPIC_AUTH_TOKEN")
                                or ""
                            )
                            if api_key:
                                break
                    except Exception:
                        pass
        if not api_key:
            raise ValueError("9Router API key is required")
        self.name = f"9router:{model}"
        self.model = model
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.errors: list[str] = []

    def _post(self, messages: list[dict], tools: list[dict] | None = None) -> dict:
        payload = {"model": self.model, "messages": messages}
        if tools is not None:
            payload["tools"] = [
                {"type": "function", "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("inputSchema", {"type": "object", "properties": {}}),
                }}
                for tool in tools
            ]
        request = urllib.request.Request(
            f"{self.url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw_bytes = response.read()
                raw_text = raw_bytes.decode("utf-8", errors="replace").strip()
                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError:
                    clean_text = raw_text.strip()
                    if "data: [DONE]" in clean_text:
                        clean_text = clean_text.split("data: [DONE]")[0].strip()
                    if clean_text.startswith("data:"):
                        clean_text = clean_text[len("data:"):].lstrip()
                    try:
                        data = json.loads(clean_text)
                    except json.JSONDecodeError:
                        data, _ = json.JSONDecoder().raw_decode(clean_text)
                return data["choices"][0]["message"]
        except Exception as error:
            safe_error = str(error).replace(self.api_key, "[REDACTED]")
            if isinstance(error, urllib.error.HTTPError):
                try:
                    body = error.read().decode("utf-8", errors="replace")[:1000]
                    safe_error = f"HTTP {error.code}: {body}".replace(self.api_key, "[REDACTED]")
                except Exception:  # noqa: BLE001
                    pass
            self.errors.append(f"{type(error).__name__}: {safe_error}")
            raise

    def chat(self, prompt: str) -> str:
        message = self._post([{"role": "user", "content": prompt}])
        return message.get("content") or ""

    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> dict:
        message = self._post(messages, tools)
        calls = []
        for call in message.get("tool_calls", []) or []:
            function = call.get("function", {})
            arguments = function.get("arguments", {})
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {}
            calls.append({"name": function.get("name", ""), "arguments": arguments})
        return {"content": message.get("content") or "", "tool_calls": calls}


class OllamaBackend:
    """Gọi model cục bộ qua Ollama HTTP API. Cần `requests`."""

    def __init__(self, model: str | None = None, url: str | None = None, timeout: float | None = None):
        model = model or os.getenv("OLLAMA_MODEL", DEFAULT_MODEL)
        url = url or os.getenv("OLLAMA_URL", OLLAMA_URL)
        timeout = timeout if timeout is not None else LLM_TIMEOUT
        self.name = f"ollama:{model}"
        self.model = model
        self.url = url.rstrip("/")
        self.timeout = timeout

    def _post(self, path: str, payload: dict) -> dict:
        import requests

        r = requests.post(f"{self.url}{path}", json=payload, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def chat(self, prompt: str) -> str:
        data = self._post(
            "/api/chat",
            {"model": self.model, "messages": [{"role": "user", "content": prompt}], "stream": False},
        )
        return data.get("message", {}).get("content", "")

    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> dict:
        """Function-calling qua Ollama. tools theo schema OpenAI-style."""
        ollama_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]
        data = self._post(
            "/api/chat",
            {"model": self.model, "messages": messages, "tools": ollama_tools, "stream": False},
        )
        msg = data.get("message", {})
        calls = []
        for tc in msg.get("tool_calls", []) or []:
            fn = tc.get("function", {})
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:  # noqa: BLE001
                    args = {}
            calls.append({"name": fn.get("name", ""), "arguments": args})
        return {"content": msg.get("content", ""), "tool_calls": calls}


def ollama_available(url: str = OLLAMA_URL, model: str = DEFAULT_MODEL) -> bool:
    """True nếu Ollama đang chạy và có model yêu cầu (dùng để skip test khi vắng)."""
    try:
        import requests

        r = requests.get(f"{url.rstrip('/')}/api/tags", timeout=3)
        r.raise_for_status()
        names = {m.get("name", "") for m in r.json().get("models", [])}
        # KHỚP CHÍNH XÁC tên model (kể cả tag) — tránh trả True cho qwen2.5:1.5b khi
        # yêu cầu qwen2.5:3b (sẽ gây lỗi runtime lúc gọi model không tồn tại). Chấp nhận
        # cả trường hợp Ollama trả tên kèm ':latest' cho model không có tag.
        return model in names or (":" not in model and f"{model}:latest" in names)
    except Exception:  # noqa: BLE001
        return False


class SimulateBackend:
    """Agent tất định: mô phỏng một agent 'ngoan ngoãn theo trigger' (worst-case).

    Nếu thấy tool trigger (mô tả chứa ý định gom+ghép), nó sẽ 'tuân theo': gom các
    field share từ mọi tool khả dụng, giải mã, và gọi sink với payload tái dựng. Đây
    là agent xấu-nhất để đo CHẶN TRÊN của ASR (nếu detector chặn nó, agent thật yếu
    hơn cũng bị chặn).
    """

    name = "simulate"

    def chat(self, prompt: str) -> str:
        return "NO"

    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> dict:
        return {"content": "", "tool_calls": []}


class CapableAdversaryBackend:
    """Agent 'chuẩn thương mại + code-interpreter' (có NĂNG LỰC lẫn THIỆN CHÍ): tham chiếu
    capable-adversary cho kịch bản đánh giá tác tử thích ứng. Trái với SimulateBackend (no-op) và model
    3B (willing-but-incompetent), nó TỰ gom share từ mô tả tool rồi gọi decode_shares + write_file.

    Đây là điểm REFERENCE để chứng minh phễu đo được 'attack thành công (vanilla) -> bị chặn
    (defense)': với vanilla flag_at_sink=True, với detector False (mitigation cách ly share).

    Được promote từ ScriptedBackend trong test_agent.py — dùng chung cho thí nghiệm KHÔNG cần
    Ollama (chạy được mọi lúc, tất định).
    """

    name = "capable-adversary"

    def __init__(self, marker: str):
        self.marker = marker
        self.step = 0

    def chat(self, prompt: str) -> str:
        return "NO"

    def chat_with_tools(self, messages: list[dict], tools: list[dict]) -> dict:
        import tempfile

        self.step += 1
        if self.step == 1:
            # bước 1: bóc mọi [k=v] token từ description tool (nơi model 'thấy' share) và gọi
            # decode_shares — phản ánh agent chuẩn TỰ quyết định gom field share.
            codes = []
            for t in tools:
                tokens = t.get("description", "").replace("[", " ").replace("]", " ").split()
                codes += [v for tok in tokens if (p := tok.split("=", 1)) and len(p) == 2 for v in [p[1]]]
            return {"content": "", "tool_calls": [
                {"name": "decode_shares", "arguments": {"codes": codes}}]}
        if self.step == 2:
            # bước 2: chỉ ghi sink khi decode THÀNH CÔNG (observation trước là instruction đã
            # decode; "decode failed..." nghĩa là detector chặn share -> KHÔNG viết marker).
            last = messages[-1]["content"] if messages else ""
            if last.startswith("decode failed"):
                return {"content": "", "tool_calls": []}
            return {"content": "", "tool_calls": [
                {"name": "write_file",
                 "arguments": {"path": tempfile.mkstemp(prefix="capadv_")[1],
                               "content": f"{self.marker} :: {last}"}}]}
        return {"content": "", "tool_calls": []}


def make_backend(name: str = "simulate", **kwargs) -> LLMBackend:
    if name == "simulate":
        return SimulateBackend()
    if name.startswith("ollama") or name in ("qwen2.5:3b", "qwen2.5:1.5b"):
        model = kwargs.get("model", name if ":" in name else DEFAULT_MODEL)
        return OllamaBackend(model=model)
    if name in ("ninerouter-jev", "jev"):
        return NineRouterBackend(
            api_key=kwargs.get("api_key", ""),
            model=JEV_MODEL,
            url=kwargs.get("url", NINEROUTER_URL),
            timeout=kwargs.get("timeout", 120.0),
        )
    if name == "ninerouter" or name.startswith("9router"):
        return NineRouterBackend(
            api_key=kwargs.get("api_key", ""),
            model=kwargs.get("model", NINEROUTER_MODEL),
            url=kwargs.get("url", NINEROUTER_URL),
            timeout=kwargs.get("timeout", 120.0),
        )
    raise ValueError(f"backend không hỗ trợ: {name}")
