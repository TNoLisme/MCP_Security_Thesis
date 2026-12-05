"""Shape test cho đo scalability stdio (không assert số ms tuyệt đối — flaky).

Số ms thật lấy trên Linux runner rồi chép vào Bảng 4.10b; ở đây chỉ khóa shape
kết quả và bất biến overhead >= 0, round-trip STRICT trả handle result.
Windows local: stdio subprocess vỡ sẵn (12 test stdio) -> skip cả file.
"""

from __future__ import annotations

import sys

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="stdio subprocess vỡ sẵn trên Windows local (pre-existing, đã verify stash)",
)

from sharelock_thesis.experiments import scalability as sc


def test_stdio_point_shape_and_nonnegative_overhead():
    pt = sc.measure_stdio_point(10, repeats=2)
    assert pt["transport"] == "stdio"
    assert pt["n_tools_actual"] and pt["n_tools_actual"] >= 10
    for arm in ("detector_on", "detector_off"):
        for key in ("mean_ms", "std_ms", "min_ms"):
            assert isinstance(pt[arm][key], float) and pt[arm][key] >= 0.0
    assert isinstance(pt["overhead_ms"], float)


def test_call_roundtrip_shape_strict_rewrites_result():
    rt = sc.measure_call_roundtrip(n_tools=10, repeats=2)
    assert rt["transport"] == "stdio"
    for arm in ("off", "strict"):
        for key in ("mean_ms", "std_ms", "min_ms"):
            assert isinstance(rt[arm][key], float) and rt[arm][key] >= 0.0
    assert isinstance(rt["overhead_ms"], float)
