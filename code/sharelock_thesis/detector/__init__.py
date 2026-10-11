# -*- coding: utf-8 -*-
"""Gói `detector`: Động cơ phát hiện runtime đa tín hiệu và bộ suy luận dung hợp ShareLock.

Module này cung cấp:
- entropy: Tính toán Shannon Entropy từng trường cục bộ (field-local entropy).
- diff: So sánh sai khác cấu trúc giữa hai snapshot danh sách công cụ tools/list.
- signal1_metadata: Tín hiệu 1 - Phân tích bất thường Metadata & Co-pattern (tĩnh).
- signal2_trigger: Tín hiệu 2 - Phân tích ý định kích hoạt gom-giải mã Trigger & Rug-pull (động).
- fusion: Bộ suy luận dung hợp trọng số Dual-path (FusionEngine) ra quyết định Pass/Warn/High.
- mitigation: Bộ điều phối giảm thiểu rủi ro, cách ly công cụ độc hại và ghi log pháp y.
"""

from .diff import ToolDiff, diff_snapshots
from .entropy import normalized_entropy, shannon_entropy
from .fusion import DecisionLevel, FusionConfig, FusionEngine, FusionResult
from .mitigation import ForensicLogger, MitigationController
from .signal1_metadata import MetadataAnomalyAnalyzer, Signal1Config
from .signal2_trigger import (
    KeywordTriggerJudge,
    Signal2Config,
    TriggerJudge,
    UpdateDiffTriggerMonitor,
)

__all__ = [
    "ToolDiff",
    "diff_snapshots",
    "shannon_entropy",
    "normalized_entropy",
    "FusionConfig",
    "DecisionLevel",
    "FusionResult",
    "FusionEngine",
    "ForensicLogger",
    "MitigationController",
    "Signal1Config",
    "MetadataAnomalyAnalyzer",
    "TriggerJudge",
    "KeywordTriggerJudge",
    "Signal2Config",
    "UpdateDiffTriggerMonitor",
]
