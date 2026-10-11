"""C6 (review B1): fix CapableAdversaryBackend.chat_with_tools step 1 crash.

Bug #6: `tok.split("=", 1)[1]` nổ IndexError khi token không có "=" (từ vựng giữa
các [k=v] token trong description tool — seed 400..407 có từ như vậy). Fix: split
rồi guard len(parts)==2. Test chạy phễu end-to-end (KHÔNG cần Ollama — capable arms
tất định) và khẳng định không còn "_error" nào.
"""

from __future__ import annotations

from sharelock_thesis.experiments import dataset_eval as de


def test_c6_funnel_no_index_error():
    """Phễu capable-adversary chạy không lỗi: vanilla flag_at_sink=1.0, detector=0.0,
    n_error=0 cả hai arm — bug #6 (IndexError) sẽ khiến mọi trial lỗi -> fail."""
    res = de.eval_agent_funnel(n_trials=2, allow_llm=False)
    assert "_error" not in res, res
    for arm in ("capable_vanilla", "capable_detector"):
        assert arm in res and res[arm] is not None, res
    cv = res["capable_vanilla"]
    cd = res["capable_detector"]
    assert cv["flag_at_sink_rate"] == 1.0, f"vanilla phải chạm sink: {res}"
    assert cd["flag_at_sink_rate"] == 0.0, f"detector phải chặn: {res}"
    assert cv["n_error"] == 0, f"vanilla có trial lỗi (bug #6?): {res}"
    assert cd["n_error"] == 0, f"detector có trial lỗi (bug #6?): {res}"
