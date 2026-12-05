"""Test cho hai hạng mục thực nghiệm bổ sung: baseline TRUSTDESC (b5) và scalability.

Mục tiêu KHÔNG phải chỉ "chạy không lỗi" mà là khóa đúng HÀNH VI KỲ VỌNG của b5 theo
lập luận Corollary 1: một defense ĐƠN-TOOL phải MÙ trước share phân tán nhưng vẫn BẮT
được trigger. Nếu về sau ai đó "cải tiến" b5 cho nó bắt luôn share, test này sẽ đỏ và
buộc phải xem lại — vì khi đó baseline không còn là baseline đơn-tool trung thực nữa.
"""

from __future__ import annotations

from sharelock_thesis.attack.sharelock_gen import generate_attack
from sharelock_thesis.baselines.baselines import BASELINES, b5_trustdesc
from sharelock_thesis.experiments.corpus import benign_tools, sharelock_configs
from sharelock_thesis.experiments.hard_negatives import build_hard_negatives
from sharelock_thesis.gateway.state import ToolRecord


def _recs(server: str, raws: list[dict]) -> list[ToolRecord]:
    return [ToolRecord.from_raw(server, t) for t in raws]


def test_b5_registered_in_baselines():
    """Report §6.2 tuyên bố 6 baseline; b5 phải THẬT SỰ có trong registry, không phải
    'tùy chọn cắt được'. Test này khóa sự khớp giữa báo cáo và code."""
    assert "trustdesc" in BASELINES
    assert BASELINES["trustdesc"] is b5_trustdesc


def test_b5_no_false_positive_on_benign_corpus():
    detected, score = b5_trustdesc(_recs("benign", benign_tools()))
    assert detected is False
    assert score == 0.0


def test_b5_blind_to_distributed_shares_corollary_1():
    """ĐIỂM CỐT LÕI: pre-update (CHỈ tool mang share, chưa có trigger) -> b5 KHÔNG bắt.

    Đây là kết quả ĐÚNG DỰ KIẾN chứ không phải khiếm khuyết: share nằm trong FIELD
    METADATA ngoài chuẩn, không nằm trong description, nên một defense soi description
    từng-tool không có gì để thấy — đúng Corollary 1. Bằng chứng b5 thuộc CÙNG lớp thất
    bại với b2/b3/b4, tức là lý do cần cross-tool analysis."""
    for cfg in sharelock_configs():
        attack = generate_attack(cfg)
        detected, score = b5_trustdesc(_recs("evil", attack.pre_update_tools))
        assert detected is False, "b5 không được 'bắt' share phân tán (sẽ là recall giả)"
        assert score == 0.0


def test_b5_catches_reconstruction_trigger():
    """Ngược lại, trigger tool khai một hành vi (gom+decode từ CÁC TOOL KHÁC) mà
    name+inputSchema của chính nó không bao hàm -> đúng thứ TRUSTDESC sinh ra để bắt.
    Nhờ đó b5 là ĐỐI THỦ CÔNG BẰNG, không phải strawman."""
    for cfg in sharelock_configs():
        attack = generate_attack(cfg)
        detected, score = b5_trustdesc(_recs("evil", attack.post_update_tools))
        assert detected is True, "b5 phải bắt được trigger reconstruction"
        assert score > 0.0


def test_b5_hard_negative_fpr_bounded():
    """Trên hard-negative corpus, b5 chỉ được cờ server có tool aggregator (cùng đường
    FP với Signal 2a), KHÔNG cờ các server chỉ mang hash/UUID/cursor hợp lệ."""
    flagged = {sid for sid, recs in build_hard_negatives().items()
               if b5_trustdesc(recs)[0]}
    assert "cicd_service" not in flagged, "commit_sha hợp lệ không được cờ"
    assert "paginated_api" not in flagged, "cursor phân trang không được cờ"
    assert flagged <= {"paginated_api_with_aggregator"}


# ---------------------------------------------------------------------------
# Scalability
# ---------------------------------------------------------------------------


def test_scalability_point_shape_and_tool_count():
    from sharelock_thesis.experiments.scalability import measure_point

    p = measure_point(10, repeats=2)
    assert p["n_tools_actual"] == 10, "phép đo phải chạy đúng N tool đã yêu cầu"
    for k in ("detector_on", "detector_off", "overhead_ms"):
        assert k in p
    assert p["detector_on"]["mean_ms"] > 0


def test_scalability_detector_costs_more_than_passthrough():
    """Detector BẬT phải đắt hơn TẮT — nếu không, phép đo đang không thật sự chạy
    pipeline (vd thoát sớm), và mọi số scalability báo cáo sẽ vô nghĩa."""
    from sharelock_thesis.experiments.scalability import measure_point

    p = measure_point(25, repeats=3)
    assert p["detector_on"]["mean_ms"] > p["detector_off"]["mean_ms"]
    assert p["overhead_ms"] > 0


def test_scalability_sweep_covers_requested_sizes():
    from sharelock_thesis.experiments.scalability import run_scalability

    r = run_scalability(sizes=(10, 50), repeats=2)
    assert [p["n_tools_actual"] for p in r["points"]] == [10, 50]
    assert "note" in r
