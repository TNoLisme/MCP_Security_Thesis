"""Gateway-Enforced Bounded Metadata Exposure — lớp prevention độc lập detector.

Đóng góp thống nhất: thay protected metadata bằng opaque handle (LCL) + duy trì ngân sách
phơi lộ raw value LŨY KẾ xuyên toàn epoch (cumulative Bound τ) + Bounded Exposure Theorem.
"""

from .enforcer import (
    RESOLVER_TOOL,
    ExposureDenied,
    PreventionEnforcer,
    Representation,
    resolver_tool_descriptor,
)
from .policy import Policy, ProtectedLeaf, protected_leaves, result_protected_leaves
from .state import (
    EpochRegistry,
    ExposureLedger,
    HandleRecord,
    LedgerMode,
    RefVault,
)

__all__ = [
    "Policy",
    "ProtectedLeaf",
    "protected_leaves",
    "result_protected_leaves",
    "RefVault",
    "ExposureLedger",
    "LedgerMode",
    "EpochRegistry",
    "HandleRecord",
    "PreventionEnforcer",
    "ExposureDenied",
    "RESOLVER_TOOL",
    "Representation",
    "resolver_tool_descriptor",
]
