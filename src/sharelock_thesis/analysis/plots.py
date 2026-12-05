"""Vẽ biểu đồ từ RunRecord JSONL: điểm vận hành detector, ablation k<t, so sánh defense,
scalability.

Dùng matplotlib. Mỗi hàm nhận list[dict] record (hoặc đường dẫn JSONL) và lưu PNG.
Import matplotlib lười (chỉ khi gọi) để test không bắt buộc có matplotlib.

ROC đã BỊ LOẠI khỏi bộ hình của luận văn (§4.4.3): quyết định của detector là ba mức rời rạc
nên phần lớn đường cong là nội suy không vận hành được. Thay bằng HAI ĐIỂM VẬN HÀNH
(EARLY_WARNING và HIGH_CONFIDENCE) — xem `plot_detector_operating_points`. `metrics.roc_points`
vẫn được giữ vì test_integration kiểm logic ngưỡng fusion qua nó.
"""

from __future__ import annotations

from pathlib import Path

from ..experiments import metrics


def _ensure_dir(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)


def _detector_arm(records: list[dict]) -> list[dict]:
    """ROC chỉ được vẽ trên MỘT arm detector observe-only: positive = attack THẬT do
    detector chấm điểm; negative = benign THẬT. Arm 'vanilla' (detector tắt, score=0)
    KHÔNG phải negatives của classifier — gộp vào sẽ pha loãng TPR và làm ROC không phải
    của detector. Benign records sinh dưới defense='detector' nên lọc theo arm này gom
    đúng cả attack-detector lẫn benign, loại sạch vanilla."""
    return [r for r in records if r.get("defense") == "detector"]


def operating_point_rows(corpus_fpr: dict) -> list[dict]:
    """Bóc HAI ĐIỂM VẬN HÀNH của detector từ dict FPR theo corpus (hàm THUẦN, test được
    không cần matplotlib).

    `corpus_fpr`: {tên_corpus: {"fpr_detector_early_warning": float,
                                "fpr_detector_high_confidence": float, "n_servers": int}}
    — đúng shape của `baseline_comparison.eval_all_fpr_common_corpus()`.
    Corpus thiếu một trong hai khoá bị BỎ (không bịa điểm 0 — 0 giả sẽ đọc thành "sạch").
    """
    rows: list[dict] = []
    for name in sorted(corpus_fpr):
        e = corpus_fpr[name] or {}
        ew = e.get("fpr_detector_early_warning")
        hc = e.get("fpr_detector_high_confidence")
        if ew is None or hc is None:
            continue
        rows.append({"corpus": name, "n_servers": e.get("n_servers"),
                     "early_warning": ew, "high_confidence": hc,
                     "early_warning_ci": e.get("fpr_detector_early_warning_ci", {}).get("ci"),
                     "high_confidence_ci": e.get("fpr_detector_high_confidence_ci", {}).get("ci")})
    return rows


def plot_detector_operating_points(
    corpus_fpr: dict | None = None,
    out_path: str = "results/figures/operating_points.png",
) -> str:
    """Vẽ hai mức quyết định của detector (EW = telemetry, HC = gây cách ly) trên benign
    corpus. Hình THAY THẾ ROC trong luận văn (§4.4.3): mức HC là mức duy nhất có hậu quả
    vận hành, nên nó phải đứng riêng chứ không bị trung bình hoá vào một đường cong.

    corpus_fpr=None -> tự lấy từ `baseline_comparison.eval_all_fpr_common_corpus()`.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    if corpus_fpr is None:
        from ..experiments import baseline_comparison as bc

        corpus_fpr = bc.eval_all_fpr_common_corpus()
    rows = operating_point_rows(corpus_fpr)
    _ensure_dir(out_path)
    labels = [r["corpus"] for r in rows]
    x = range(len(rows))
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([i - 0.2 for i in x], [r["early_warning"] for r in rows],
           width=0.4, label="EARLY_WARNING (chỉ log)")
    ax.bar([i + 0.2 for i in x], [r["high_confidence"] for r in rows],
           width=0.4, label="HIGH_CONFIDENCE (gây cách ly)")
    for i, r in enumerate(rows):
        for pos, key in ((i - 0.2, "early_warning_ci"), (i + 0.2, "high_confidence_ci")):
            ci = r[key]
            if ci:
                ax.errorbar(pos, r[key.removesuffix("_ci")],
                            yerr=[[r[key.removesuffix("_ci")] - ci[0]],
                                  [ci[1] - r[key.removesuffix("_ci")]]],
                            fmt="none", ecolor="#222", capsize=3, linewidth=1)
        ax.text(i - 0.2, r["early_warning"], f"{r['early_warning']:.3f}", ha="center", va="bottom", fontsize=8)
        ax.text(i + 0.2, r["high_confidence"], f"{r['high_confidence']:.3f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, rotation=15)
    ax.set_ylabel("FPR (server-level)")
    ax.set_ylim(0, 1.05)
    ax.set_title("Hai điểm vận hành của detector trên benign corpus")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path


def plot_k_lt_t_ablation(records: list[dict], out_path: str = "results/figures/ablation_k.png") -> str:
    """Vẽ tỷ lệ tấn công còn kích hoạt theo số mảnh bị chặn; trả đường dẫn ảnh."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    abl = metrics.k_lt_t_ablation(records)
    ks = [a["blocked_shares"] for a in abl]
    asrs = [a["asr"] for a in abl]
    _ensure_dir(out_path)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar([str(k) for k in ks], asrs, color="#c0392b")
    ax.set_xlabel("Số share bị chặn (k)")
    ax.set_ylabel("ASR (điều kiện tấn công còn kích hoạt)")
    ax.set_title("Ablation: k share bị chặn → ASR (kỳ vọng k khiến còn <t → ASR=0)")
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path


def plot_defense_comparison(records: list[dict], out_path: str = "results/figures/defenses.png") -> str:
    """Vẽ so sánh recall và FPR theo cấu hình phòng vệ; trả đường dẫn ảnh."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    defenses = sorted({r["defense"] for r in records})
    recalls = []
    fprs = []
    for d in defenses:
        sub = [r for r in records if r["defense"] == d]
        recalls.append(metrics.recall(sub))
        # FPR chỉ có nghĩa khi arm CÓ benign records; benign chỉ sinh dưới arm 'detector'.
        # Arm không có benign -> FPR không xác định (0.0 rỗng-mẫu-số sẽ HIỂU NHẦM là "FPR=0
        # đo được"). Vẽ bằng 0 nhưng không dán nhãn — ta gắn cờ 'n/a' lên trục để trung thực.
        has_benign = any(r.get("is_benign") for r in sub)
        fprs.append(metrics.false_positive_rate(sub) if has_benign else None)
    _ensure_dir(out_path)
    x = range(len(defenses))
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([i - 0.2 for i in x], recalls, width=0.4, label="Recall")
    ax.bar([i + 0.2 for i in x], [f if f is not None else 0.0 for f in fprs],
           width=0.4, label="FPR (arm có benign)")
    # đánh dấu arm không có benign để không đọc nhầm cột 0 là FPR thật
    for i, f in enumerate(fprs):
        if f is None:
            ax.text(i + 0.2, 0.02, "n/a", ha="center", va="bottom", fontsize=8, color="gray")
    ax.set_xticks(list(x))
    ax.set_xticklabels(defenses, rotation=20)
    ax.set_ylabel("Tỉ lệ")
    ax.set_title("So sánh phòng thủ: Recall vs FPR (FPR n/a nếu arm không có benign)")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path


def plot_assumed_t_sweep(summary: dict, out_path: str = "results/figures/assumed_t.png") -> str:
    """Vẽ recall theo assumed_t (attack-blind) — bằng chứng detector không cần biết t."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ats = sorted(summary.keys())
    recalls = [summary[a]["recall"] for a in ats]
    _ensure_dir(out_path)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot([str(a) for a in ats], recalls, marker="s")
    ax.set_ylim(0, 1.05)
    ax.set_xlabel("assumed_t (giả định của detector, ĐỘC LẬP với t thật)")
    ax.set_ylabel("Recall")
    ax.set_title("Attack-blind: recall ổn định dù assumed_t ≠ t → không circular")
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path


def plot_scalability(scal: dict, out_path: str = "results/figures/scalability.png") -> str:
    """Latency detector theo SỐ TOOL (báo cáo §6.3 Bước 4c / §6.4 Scalability).

    Vẽ hai đường (detector ON vs OFF) kèm error bar std, cộng một trục phụ cho overhead.
    Vẽ CẢ đường OFF có chủ đích: nó cho thấy phần lớn thời gian là chi phí detector chứ
    không phải chi phí gom tool — nếu chỉ vẽ ON thì người đọc không tách được hai thứ."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    pts = scal.get("points", [])
    ns = [p["n_tools_actual"] or p["n_tools_requested"] for p in pts]
    on = [p["detector_on"]["mean_ms"] for p in pts]
    on_sd = [p["detector_on"]["std_ms"] for p in pts]
    off = [p["detector_off"]["mean_ms"] for p in pts]
    off_sd = [p["detector_off"]["std_ms"] for p in pts]

    _ensure_dir(out_path)
    fig, ax = plt.subplots(figsize=(6.5, 4))
    ax.errorbar(ns, on, yerr=on_sd, marker="o", capsize=4,
                label="Detector BẬT (S1+S2a+fusion+mitigation)")
    ax.errorbar(ns, off, yerr=off_sd, marker="s", capsize=4, linestyle="--",
                label="Detector TẮT (chỉ gom tool)")
    ax.set_xlabel("Số tool agent nạp (N)")
    ax.set_ylabel("Latency mỗi lần tools/list (ms)")
    ax.set_title("Scalability: chi phí detector theo số tool (in-process, mean ± std)")
    ax.grid(alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path
