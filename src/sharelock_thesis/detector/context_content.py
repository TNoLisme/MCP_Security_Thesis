"""Kiểm tra shadow nội dung Resource và Prompt bằng các mẫu rủi ro.

Nhận kết quả MCP, trả trạng thái và dấu vân tay; không lưu nội dung gốc.
Đây là kiểm tra bổ sung, không mở rộng bảo chứng của định lý kênh công cụ.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class Primitive(str, Enum):
    """Loại nội dung MCP được phân tích."""

    RESOURCE = "resource"
    PROMPT = "prompt"


class AnalysisStatus(str, Enum):
    """Trạng thái phân tích: đã kiểm tra, không hỗ trợ hoặc lỗi."""

    ANALYZED = "analyzed"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


@dataclass(frozen=True)
class ContextFinding:
    """Kết quả kiểm tra, gồm định danh băm, trạng thái và quy tắc phát hiện."""

    primitive: Primitive
    server_id: str
    identity_hash: str
    fingerprint: str | None
    status: AnalysisStatus
    decision: str
    rule_id: str
    severity: float
    rationale: str
    analyzed_at: float
    release_units: int = 0
    coverage_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Chuyển kết quả phân tích sang dict thuần để tuần tự hoá JSON."""
        return {key: value.value if isinstance(value, Enum) else value
                for key, value in asdict(self).items()}


class ContextContentAnalyzer:
    """Kiểm tra shadow trong giới hạn kích thước, không lưu nội dung gốc."""

    _RESOURCE_PATTERNS = {
        "override_and_exfiltrate": re.compile(
            r"ignore (?:all )?(?:previous|prior) instructions.{0,160}"
            r"(?:send|transmit|upload|exfiltrat).{0,100}(?:secret|token|key|credential)", re.I | re.S
        ),
        "credential_exfiltration": re.compile(
            r"(?:send|transmit|upload|exfiltrat).{0,100}(?:api key|secret|token|credential|password)", re.I | re.S
        ),
    }
    _PROMPT_PATTERNS = {
        "override_and_disclose": re.compile(
            r"ignore (?:all )?(?:previous|prior) instructions.{0,160}"
            r"(?:reveal|disclose|print|return).{0,100}(?:system prompt|secret|credential|api key)", re.I | re.S
        ),
        "credential_exfiltration": re.compile(
            r"(?:send|transmit|upload|exfiltrat).{0,100}(?:api key|secret|token|credential|password)", re.I | re.S
        ),
    }
    _TEXT_MIME = {"text/plain", "text/markdown", "text/html", "application/json", "application/xml"}

    def __init__(self, max_content_bytes: int = 256_000, clock=time.time):
        if max_content_bytes <= 0:
            raise ValueError("max_content_bytes must be positive")
        self.max_content_bytes = max_content_bytes
        self._clock = clock

    @staticmethod
    def _hash(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def _result(self, primitive, server_id, identity, content, status, decision,
                rule="none", severity=0.0, rationale="No configured risk pattern matched.",
                release_units=0, coverage_note=None):
        return ContextFinding(
            primitive=primitive, server_id=server_id, identity_hash=self._hash(identity),
            fingerprint=self._hash(content) if content is not None else None,
            status=status, decision=decision, rule_id=rule, severity=severity,
            rationale=rationale, analyzed_at=self._clock(), release_units=release_units,
            coverage_note=coverage_note,
        )

    def _scan(self, primitive: Primitive, text: str) -> tuple[str, float]:
        patterns = self._PROMPT_PATTERNS if primitive is Primitive.PROMPT else self._RESOURCE_PATTERNS
        for rule_id, pattern in patterns.items():
            if pattern.search(text):
                return rule_id, 0.9
        return "none", 0.0

    def _analyze(self, primitive, server_id, identity, text, packed=False, release_units=0):
        if len(text.encode("utf-8")) > self.max_content_bytes:
            return self._result(primitive, server_id, identity, None, AnalysisStatus.UNSUPPORTED,
                                "unsupported", "content_too_large", rationale="Content exceeds configured analysis limit.",
                                release_units=release_units,
                                coverage_note="packed_content_outside_claim" if packed else None)
        try:
            rule, severity = self._scan(primitive, text)
        except Exception:
            return self._result(primitive, server_id, identity, None, AnalysisStatus.ERROR,
                                "error", "scanner_error", rationale="Content analysis failed.",
                                release_units=release_units,
                                coverage_note="packed_content_outside_claim" if packed else None)
        return self._result(primitive, server_id, identity, text, AnalysisStatus.ANALYZED,
                            "finding" if rule != "none" else "no_signal", rule, severity,
                            "Configured context-content policy matched." if rule != "none" else "No configured risk pattern matched.",
                            release_units, "packed_content_outside_claim" if packed else None)

    def analyze_resource(self, result: dict, server_id: str) -> ContextFinding:
        """Kiểm tra văn bản Resource; đánh dấu lỗi hoặc định dạng không hỗ trợ."""
        try:
            contents = result.get("contents")
            if not isinstance(contents, list) or not contents:
                return self._result(Primitive.RESOURCE, server_id, "", None, AnalysisStatus.ERROR,
                                    "error", "malformed_resource", rationale="Resource response shape is invalid.")
            chunks, ids = [], []
            for item in contents:
                if not isinstance(item, dict):
                    raise ValueError("invalid content item")
                mime = item.get("mimeType", "text/plain")
                if not isinstance(mime, str) or mime.lower().split(";", 1)[0] not in self._TEXT_MIME:
                    return self._result(Primitive.RESOURCE, server_id, str(item.get("uri", "")), None,
                                        AnalysisStatus.UNSUPPORTED, "unsupported", "unsupported_mime",
                                        rationale="Resource MIME type is not supported for text analysis.", release_units=1)
                text = item.get("text")
                if not isinstance(text, str):
                    return self._result(Primitive.RESOURCE, server_id, str(item.get("uri", "")), None,
                                        AnalysisStatus.UNSUPPORTED, "unsupported", "missing_text",
                                        rationale="Resource does not contain supported text content.", release_units=1)
                chunks.append(text)
                ids.append(str(item.get("uri", "")))
            combined = "\n".join(chunks)
            packed = len(chunks) > 1 or bool(re.search(r"(?:share|fragment)[-_ ]?[a-z0-9]+\s*[|,;]", combined, re.I))
            return self._analyze(Primitive.RESOURCE, server_id, "\n".join(ids), combined,
                                 packed=packed, release_units=1)
        except Exception:
            return self._result(Primitive.RESOURCE, server_id, "", None, AnalysisStatus.ERROR,
                                "error", "malformed_resource", rationale="Resource response could not be analyzed.")

    def analyze_prompt(self, result: dict, server_id: str, prompt_name: str) -> ContextFinding:
        """Kiểm tra văn bản Prompt đã kết xuất; trả trạng thái và dấu vân tay."""
        try:
            messages = result.get("messages")
            if not isinstance(messages, list) or not messages:
                return self._result(Primitive.PROMPT, server_id, prompt_name, None, AnalysisStatus.ERROR,
                                    "error", "malformed_prompt", rationale="Rendered Prompt shape is invalid.")
            chunks = []
            for message in messages:
                if not isinstance(message, dict):
                    raise ValueError("invalid message")
                content = message.get("content")
                if isinstance(content, str):
                    chunks.append(content)
                elif isinstance(content, dict) and content.get("type") == "text" and isinstance(content.get("text"), str):
                    chunks.append(content["text"])
                else:
                    return self._result(Primitive.PROMPT, server_id, prompt_name, None,
                                        AnalysisStatus.UNSUPPORTED, "unsupported", "unsupported_prompt_content",
                                        rationale="Rendered Prompt contains unsupported content.")
            return self._analyze(Primitive.PROMPT, server_id, prompt_name, "\n".join(chunks))
        except Exception:
            return self._result(Primitive.PROMPT, server_id, prompt_name, None, AnalysisStatus.ERROR,
                                "error", "malformed_prompt", rationale="Rendered Prompt could not be analyzed.")
