# ARCHITECTURE — Bản đồ luồng & Impact Map

> **Mục đích:** một chỗ duy nhất trả lời *"sửa file này thì ảnh hưởng luồng nào, test nào
> phải chạy, số nào trong [report_main.md](report_main.md) phải đo lại"*.
>
> **Quy ước:** đọc file này TRƯỚC khi sửa code. Khi sửa code làm đổi luồng / bất biến /
> số liệu → cập nhật file này **trong cùng commit**. Line number là của snapshot bên dưới;
> symbol name mới là thứ bền — tra bằng symbol trước, line chỉ để nhảy nhanh.
>
> **Snapshot:** 2026-10-16 · current evaluation rerun: 2026-10-07 · C6 MuseSpark 10 seed/arm đã có checkpoint; Jev shadow smoke run ghi nhận 12/12 valid responses, trigger `8/8`, benign `0/4` trên tập nhỏ. Đây không phải benchmark deployment; Jev vẫn không nằm trong hot path. Test count phải lấy từ lệnh chạy thực tế của checkout hiện tại; các số `397 passed, 5 skipped` bên dưới là snapshot lịch sử, không phải trạng thái hiện tại.

---

## 0. Cây tài liệu & quy tắc chống trích nhầm

| File | Vai trò | Khi nào sửa |
|---|---|---|
| [report_main.md](report_main.md) | **LUẬN VĂN CHÍNH** — nguồn số DUY NHẤT được trích | Mỗi lần có kết quả đo mới |
| [eval_design.md](eval_design.md) | Thiết kế đánh giá: bộ chỉ số theo 6 khía cạnh, độ tin cậy từng chỉ số, các cặp đánh đổi, đối chiếu theo khía cạnh | Khi thêm/bớt chỉ số hoặc đo thêm một cặp đánh đổi |
| [eval_runs.md](eval_runs.md) | Đặc tả CÁC LẦN CHẠY: đơn vị một lần chạy, khía cạnh đơn-công-cụ (S1–S9 với mức tái lập), sáu trục dataset đa-công-cụ, bốn kịch bản bóc tách từng lớp phòng thủ (Ablation), ma trận kịch bản × chỉ số |
| `ARCHITECTURE.md` (file này) | Bản đồ luồng + impact map + invariant→test | Mỗi commit đổi luồng/bất biến/số liệu |
| [code_review_security_critique.md](code_review_security_critique.md) | Phản biện bảo mật TIER 1–3 + bản đồ bằng chứng `file:line` (đối tượng: hội đồng) | Khi vá / phát hiện lỗ mới |
| [code_review_limitations.md](code_review_limitations.md) | Sổ phân tích giới hạn kỹ thuật và các phương án hoàn thiệnW7 (đối tượng: người phát triển) | Khi đóng / mở một GAP |
| [sharelock_phan_tich_tieng_viet.md](sharelock_phan_tich_tieng_viet.md) | Hồ sơ phân tích nghiên cứu ShareLock theo từng mục + verify gap nghiên cứu | Chỉ đọc |
| [_sharelock_fulltext_extracted.txt](_sharelock_fulltext_extracted.txt) | Toàn văn PDF công bố ShareLock gốc (nguồn sơ cấp để đối chiếu số) | Chỉ đọc |
| [paper_summary_and_analysis.md](paper_summary_and_analysis.md) | Tóm tắt 20 bài related work (nền cho Ch.2) | Khi mở rộng tổng quan tài liệu |
| *(không còn trên đĩa)* | `archive/` đã xóa ngày 2026-09-17: đề cương đề tài, bản luận văn v1, kế hoạch khắc phục kỹ thuật, hai báo cáo tiến độ. Vẫn còn trong git history | Tra bằng `git show` khi cần số cũ — không hồi sinh thành file |

**Quy tắc số liệu:** các bản cũ đã xóa (`thesis_v1_draft.md` ghi 313 test và bảng ablation 7 arm)
**không** khớp code hiện tại — nếu cần tra thì `git show`, và không trích vào luận văn. Mọi con số vào
luận văn phải lấy từ `report_main.md`, và `report_main.md` phải lấy từ `code/results/*.json` của
đúng commit đang ghi.

---

## 1. Bản đồ module

| File | Trách nhiệm | Symbol chốt |
|---|---|---|
| `code/sharelock_thesis/gateway/gateway.py` | Trục điều phối: gọi router 1 lần, snapshot, chạy 2 signal, fusion, mitigation, prevention rewrite | `DetectorGateway.on_tools_list` · `route_tool_call` · `_apply_prevention` |
| `code/sharelock_thesis/gateway/router.py` | Fan-out nhiều backend + namespacing `server__tool` + gom notification | `ServerRouter.aggregate_tools_list` · `namespace_from_aggregate` · `poll_notifications` |
| `code/sharelock_thesis/gateway/state.py` | `Snapshot` / `Finding` / `DetectorState` (history + version) | `DetectorState.record_snapshot` · `aggregate_tools` |
| `code/sharelock_thesis/domain/records.py` | Kiểu trung lập dùng chung 3 lớp: `ToolRecord`, `STANDARD_KEYS`, walker schema | `ToolRecord.metadata_fields` · `iter_schema_data_value_leaves` |
| `code/sharelock_thesis/detector/signal1_metadata.py` | Co-pattern đếm-field + 5 discriminator + tương quan cấu trúc | `MetadataAnomalyAnalyzer.analyze` · `decodes_to_*` · `structurally_strong` |
| `code/sharelock_thesis/detector/signal2_trigger.py` | Quét trigger đa kênh textual + tương quan rug-pull | `UpdateDiffTriggerMonitor.scan_present` · `on_list_changed` · `_judge_candidates` |
| `code/sharelock_thesis/detector/fusion.py` | Gộp điểm → 3 mức; hai đường tới HIGH | `FusionEngine.fuse` · `path_rugpull` · `path_copresent` |
| `code/sharelock_thesis/detector/mitigation.py` | Cách ly share-tool + trigger-tool ở mức HC; log forensic | `MitigationController.suspicious_tool_names` · `apply` |
| `code/sharelock_thesis/detector/diff.py` | Diff hai snapshot (state-based, không phụ thuộc notification) | `diff_snapshots` · `_tool_digest` |
| `code/sharelock_thesis/prevention/policy.py` | Định nghĩa protected channel + release unit + STRICT/SELECTIVE | `protected_leaves` · `result_protected_leaves` · `ProtectedLeaf.root_id` |
| `code/sharelock_thesis/prevention/state.py` | Vault handle, ledger lũy kế, epoch registry | `RefVault` · `ExposureLedger.authorize` · `EpochRegistry` |
| `code/sharelock_thesis/prevention/enforcer.py` | Reference monitor: rewrite ↔ authorize ↔ materialize | `PreventionEnforcer.rewrite_tools_list` · `_authorize_tokens` · `resolve_refs` |
| `code/sharelock_thesis/attack/` | Tái hiện ShareLock: `shamir.py` (SSS), `codec.py` (song ánh), `sharelock_gen.py` (3 pha + evasion) | `generate_attack` · `camouflage_seq` · `reconstruct_multi` |
| `code/sharelock_thesis/servers/` | MCP server tối giản: `base_server.py` (stdio JSON-RPC), `poisoned_server.py` (rug-pull), `fs_server.py` (sink), `stdio_client.py` (MITM byte stream) | `BaseMCPServer.handle_message` · `PoisonedServer.trigger_rugpull` |
| `code/sharelock_thesis/experiments/demo_defense.py` | Offline deterministic defense demonstration: vanilla sink control vs STRICT bounded exposure; no provider/network | `run_demo` · `main` | [test_demo_defense.py](../code/tests/test_demo_defense.py) |
| `code/sharelock_thesis/agent/react_loop.py` | Agent tất định worst-case + agent LLM thật, phễu 3 mức | `ScriptedReconstructionAgent.run` · `LLMReActAgent.run` · `_try_decode` |
| `code/sharelock_thesis/baselines/baselines.py` | 4 baseline đơn-tool không-LLM | `b2_static_scan` · `b3_judge_single` · `b4_whole_entropy` · `b5_trustdesc` |
| `code/sharelock_thesis/experiments/` | Harness đánh giá (xem §7) | `run_eval.main` · `build_prevention_summary` · `baseline_comparison.run_all` · `metrics.wilson_ci` (nhà chính của CI) |

---

## 2. Luồng A — `tools/list` (đường nóng, chạy mọi lần agent list)

Tất cả trong `DetectorGateway.on_tools_list()` (`gateway/gateway.py:107`):

| # | Bước | Vị trí | Bất biến phải giữ |
|---|---|---|---|
| 1 | Gọi `router.aggregate_tools_list()` **đúng MỘT lần** | `gateway.py:123` | Server không idempotent phải cho agent và detector thấy **cùng** nội dung |
| 2 | `namespace_from_aggregate(agg)` → flat cho agent | `gateway.py:124` | Không được gọi lại `server.tools()` (lỗ đã vá) |
| 3 | Nếu detector tắt: `_apply_prevention` rồi return sớm | `gateway.py:125-127` | Prevention phải chạy cả khi detector off |
| 4 | Nếu `prevention_before_detector`: rewrite trước, dựng lại `agg` từ bản đã rewrite | `gateway.py:133-140` | Chỉ dùng để **đo interference**, không phải đường mặc định |
| 5 | `_ingest_snapshots(agg)` → version chỉ tăng khi diff khác rỗng | `gateway.py:142` / `gateway.py:73` | Agent list nhiều lần KHÔNG được làm phồng tương quan rug-pull |
| 6 | Signal 1 trên `state.aggregate_tools()` (view cross-tool, dữ liệu **thô**) | `gateway.py:145-146` | Detector luôn thấy raw; chỉ bản forward cho agent mới bị stub |
| 7 | Đánh dấu `_share_suspect_at_version` cho mọi server có finding `co_pattern` | `gateway.py:157-163` | Recall mitigation KHÔNG được phụ thuộc `struct_correlated` |
| 8 | Signal 2a `scan_present` trên **mọi** server (độc lập notification) | `gateway.py:182-187` | Attacker bỏ notification vẫn phải bị bắt |
| 9 | `poll_notifications()` + tự thêm server có `len(history) >= 2` | `gateway.py:194-201` | State-based: không cần server báo |
| 10 | Signal 2b `on_list_changed` → `score_trigger_correlated` | `gateway.py:202-226` | Chỉ trigger **correlated** mới vào score mạnh |
| 11 | Trigger-conditional hash re-inclusion + retroactive rug-pull | `gateway.py:238-277` | Re-include chỉ ĐẾM canonical; vẫn cần `>= assumed_t` field cùng server |
| 12 | Tính `copattern_strong` / `trigger_present` → `fusion.fuse(...)` | `gateway.py:287-299` | Hai đường HIGH phải tách: rug-pull **miễn** gate struct, đồng-hiện-diện **đòi** gate struct |
| 13 | `mitigation.apply` → cách ly ở HC | `gateway.py:302` / `mitigation.py:59` | Chỉ cách ly tool trong evidence `co_pattern` + tool trigger; không collateral |
| 14 | `_apply_prevention(filtered, agg, epoch_id)` → stub + chèn `gateway__metadata` | `gateway.py:303-307` / `gateway.py:310` | `epoch_id=None` → `ExposureDenied` (fail-closed) |

**Điểm dễ vỡ nhất:** bước 1 (gọi 2 lần → lỗ non-idempotent), bước 5 (version phồng → rug-pull
giả), bước 12 (gộp `score_trigger_present` vào đường rug-pull → FP mức HC, lỗ đã vá một lần).

---

## 3. Luồng B — `tools/call`

`DetectorGateway.route_tool_call()` (`gateway.py:347`). Ba nhánh:

| Nhánh | Điều kiện | Đường đi | Bất biến |
|---|---|---|---|
| Prevention tắt | `self.prevention is None` | forward thẳng router | Hành vi legacy |
| Thiếu epoch | `epoch_id is None` | raise `ExposureDenied` | Fail-closed, không lộ raw |
| Resolver | `name == RESOLVER_TOOL` (`gateway__metadata`) | `resolve_refs(refs, epoch)` → `{"resolved": {...}}`, **không** forward backend | Cùng budget với materialize tự động |
| Tool thường | còn lại | `authorize_and_materialize(args)` → forward raw → `rewrite_tool_result` chiều về | Chiều về cùng vault/ledger; error + resolver **bypass** để không double-stub |

**Hàm authorization DUY NHẤT:** `PreventionEnforcer._authorize_tokens` (`enforcer.py:241`).
Mọi đường resolve (auto trong args, resolver tường minh, result handle) đều đi qua đây → **một**
ngân sách. Thêm đường resolve thứ hai = phá tính chất một-budget → phải sửa cả file này.

---

## 4. Luồng C — vòng đời epoch

| Bước | Ai gọi | Vị trí | Ghi chú |
|---|---|---|---|
| Mint | trusted host (harness) | `prevention/enforcer.py:152` → `EpochRegistry.begin` | Gate bằng `host_secret` (`_check_host_secret`, `enforcer.py:141`); `None` = legacy |
| Derive subject | mọi đường authorize | `enforcer.py:173 _subject_of_or_deny` | Subject KHÔNG do caller truyền; epoch chưa mint/đã end → deny |
| Issuer gate (tuỳ chọn) | `epoch_issuer` callback | `enforcer.py:181` | Fail-closed khi issuer phủ nhận |
| Verify ngoài băng | host khác | `enforcer.py:165 verify_epoch_token` | Cho trường hợp epoch qua mạng |
| End + prune | trusted host | `enforcer.py:156` → `RefVault.prune_epoch` + `ExposureLedger.prune_epoch` | Handle cũ thành `forged`; budget epoch mới sạch |

**Còn mở (không phải bug):** ai được gọi `begin_epoch` ở tầng mạng (mTLS / per-process identity)
vẫn là giả định deployment — ghi ở `report_main.md` §5.2.

---

## 5. Bất biến & test bảo vệ

Sửa bất kỳ dòng nào dưới đây → **phải** chạy test tương ứng, và nếu đổi hành vi thì cập nhật
`report_main.md`.

| # | Bất biến | Nơi hiện thực | Test bảo vệ |
|---|---|---|---|
| Bất biến I1 (Unforgeable Handle) | Mọi protected object thành unforgeable handle trước khi tới agent | `enforcer.rewrite_tools_list` | `test_prevention_{state,policy,integration}.py` |
| Bất biến I2 (Complete Mediation) | Mọi release qua reference monitor (complete mediation) | `_authorize_tokens` là đường duy nhất | `test_prevention_integration.py` |
| Bất biến I3 (Cumulative Ledger) | Ledger lũy kế, atomic, xuyên epoch | `ExposureLedger.authorize` (per-epoch lock) | `test_prevention_state.py` · `test_bounded_exposure_eval.py::eval_concurrent` |
| Bất biến I4 (Epoch Capability) | Subject/epoch không reset được | epoch-as-capability + host secret | `test_epoch_auth.py` (5) |
| A5 | Share không cấp qua kênh ngoài protected channel | `policy.protected_leaves` (7 nhóm kênh) | `test_prevention_policy*` · `test_prevention_result.py` (9) |
| A6 | One-share-per-unit | **giả thiết**, không enforce — GAP packed | `test_packed_text_single_unit_nonclaim` |
| A7 | Tái dựng cần `>= t` unit | hệ quả đại số SSS | `test_shamir.py` |
| A8 | STRICT + `tau < t` | cấu hình | `test_bounded_exposure_eval.py::eval_tau_grid` |
| F1 | Hai đường HIGH tách đúng gate | `fusion.py:87,89` | `test_detector.py::test_static_present_alone_does_not_bypass_struct_gate` |
| F2 | LÁCH A/B (không notification) vẫn HIGH | fusion đường đồng-hiện-diện | `test_integration.py::test_lach_b_*` |
| F3 | Detector thấy raw trước khi prevention rewrite | `gateway.py:145` vs `:303` | `test_detection_sees_raw_before_prevention_rewrites` |
| F4 | Gateway gọi `server.tools()` đúng 1 lần/request | `gateway.py:123` | `test_gateway_calls_tools_exactly_once_per_request_*` |
| F5 | `structurally_strong` bắt được 5 đường né (struct/bigint/blob/xor/canonical-reinclude) | `signal1_metadata.py:520` | `test_xor_discriminator.py` · `test_detector.py` |

---

## 6. Impact map — sửa X thì phải kiểm gì

| Sửa ở đâu | Ảnh hưởng luồng | Phải chạy | Phải cập nhật |
|---|---|---|---|
| `policy.protected_leaves` (thêm/bớt kênh) | B (§3), luồng A bước 14 | `test_prevention_*.py`, `test_bounded_exposure_eval.py` | **Số BUP dịch chuyển** → Bảng 4.6 + §4.5.8 trong `report_main.md`; coverage map §3.7 |
| `enforcer._authorize_tokens` / `ExposureLedger` | B, C | `test_prevention_state.py`, `test_epoch_auth.py`, `test_prevention_result.py` | §3.5–3.6, Bảng 4.5 |
| `RefVault.mint/resolve_current` | B, C | `test_prevention_hardening.py` | §3.5.3 |
| `signal1` discriminator / `structurally_strong` | A bước 6, 12 | `test_detector.py`, `test_xor_discriminator.py` | §3.3.2, §3.3.4, Bảng 4.8 |
| `signal1` co-pattern ngưỡng (`assumed_t`, `cross_server_warn_min`) | A bước 6, 12 | `test_detector.py`, `test_baseline_comparison.py` | Bảng 4.2/4.9 (FPR) |
| `signal2` patterns / `_judge_candidates` | A bước 8–10 | `test_detector.py` | §3.3.3, Bảng 4.3a |
| `fusion` (ngưỡng, hai đường) | A bước 12 | `test_detector.py`, `test_integration.py` | §3.4, Bảng 4.4 |
| `mitigation.suspicious_tool_names` | A bước 13 | `test_detector.py` | §3.8 |
| `router` (namespacing, notification) | A bước 1–3, B | `test_router.py`, `test_stdio_*.py` | §3.8 |
| `gateway.on_tools_list` (thứ tự bước) | Toàn bộ A | `test_integration.py`, `test_detector.py` | §3.8, Thuật toán 2 |
| `experiments/metrics.py` (`wilson_ci`, `cluster_bootstrap_ci`, `cluster_mean_ci`, `expected_false_isolations`, `asr_real_at3`; ablation validity/error accounting) | Mọi bảng tỷ lệ | `test_metrics_ci.py`, `test_ablation_validity.py`, `test_eval_hardening.py`, `test_aggregate.py` | §4.4.4, Bảng 4.2/4.4/4.12 |
| `experiments/bounded_exposure_eval.py` (trục kênh) | K2 coverage | `test_eval_hardening.py`, `test_bounded_exposure_eval.py` | Bảng 4.5/4.5b |
| `experiments/benign_workflows.py` (`channel=`) | K5 frontier | `test_eval_hardening.py` | Bảng 4.6 |
| `attack/sharelock_gen` (thêm evasion) | A, eval | `test_sharelock_gen.py`, `test_detector.py` | §4.5.2, Bảng 4.8 |
| `agent/react_loop` (phễu) | ASR | `test_agent.py`, `test_c6_funnel.py` | §4.5.5, Bảng 4.3b |
| `baselines/baselines.py` | Khung đối chiếu | `test_baselines*.py` | §4.5.9, Bảng 4.7–4.9 |

**Test suite đầy đủ:** `python -m pytest code/tests --no-llm -rs` — snapshot 2026-09-28: 397 passed, 5 skipped (3 LLM chủ động hoãn; 2 stdio portability trên Windows).

---

## 7. Entry point eval → số → bảng trong luận văn

| Lệnh | Sinh file | Cho ra số nào | Bảng/mục trong `report_main.md` |
|---|---|---|---|
| `python -m sharelock_thesis.experiments.run_eval --no-llm --ablation-trials 10` | `code/results/eval_summary.json` | A (grid), B/B2/B3, B4, C1/C1b/C2/C3/C4, C5 keyword, C6 capable + LLM exploratory, C7/C8, D ablation (validity-gated ASR), S2 deterministic lexical recall, S7 synthetic TCR/ASE | §4.5.1–4.5.8, Bảng 4.2/4.4/4.5/4.6 |
| `python -m sharelock_thesis.experiments.baseline_comparison` | `code/results/baseline_comparison.json` | P1–P4; baseline comparison, không phải bản gốc MCP-Guard/TRUSTDESC/mcp-scan | §4.5.9, Bảng 4.7–4.9 |
| `python -m sharelock_thesis.experiments.aggregate` | thống kê bootstrap per-arm | CI 95% | §4.4 quy ước |
| `code/sharelock_thesis/experiments/scalability.py` | — | latency theo số tool (**in-process**; stdio không đo — §4.5.10) | §4.5.10, Bảng 4.10 |
| `python -m sharelock_thesis.experiments.bounded_exposure_eval` | — | E-tau-grid, E-coverage, E-concurrent, E-interference | §4.5.6 (interference), §3.7 (coverage) |

Cờ `--ablation-trials N` (mặc định 10) điều khiển số trial mỗi arm ablation; đơn vị quan sát độc lập là (kịch bản × trial) nên 10 trial × 4 kịch bản = 40 mẫu/arm. `run_eval` cũng sinh `results/figures/operating_points.png` (Hình 4.1) qua `plots.plot_detector_operating_points`.

**Cảnh báo trích dẫn:** `aggregate.py` tự đánh dấu `overall` là `_do_not_cite` (trộn vanilla +
detector). Chỉ trích **per-arm / per-dataset**. Con số latency toàn bộ là **in-process**, chưa
gồm byte stdio production.

---

## 8. GAP / non-claim registry

Đây là ranh giới đã khai, **không phải** lỗi bị bỏ sót. Chi tiết + trạng thái vá ở
[code_review_limitations.md](code_review_limitations.md); bảng coverage ở `report_main.md` §3.7.

| GAP | Vì sao ngoài bảo chứng | Khóa bằng |
|---|---|---|
| Packed-scalar (t share trong 1 leaf) | Vi phạm A6 — gateway đếm 1 unit | `test_theorem_boundary.py::test_packed_scalar_can_carry_multiple_shares_within_one_unit` (non-claim) |
| Packed-text trong tool-result | Cùng lý do, ở kênh result | `test_prevention_result.py::test_packed_text_single_unit_nonclaim` |
| `resources/*`, `prompts/*`, notification payload | Ngoài protected channel | liệt kê ở §3.7, chưa có test |
| Detection là heuristic, không formal | Corollary 1: không detector tĩnh nào bắt mọi cách ngụy trang mà không FP | ghi ở §3.3.2 + §5.2 |
| Jev `openrouter/typesafe/jev-router` | Shadow-only adapter; recorded smoke run: 12/12 valid responses, trigger `8/8`, benign `0/4`, Wilson CI rộng do n nhỏ; chưa đo latency, holdout hoặc generalization | `code/results/jev_shadow_eval.json`; không trích `llm_shadow_eval.json` làm Jev result |
| Corpus benign là realism tổng hợp (`_meta` builder-injected) | MCP thật không ship metadata mờ | caveat §4.3, §4.7 |
| Agent LLM thật (MuseSpark 1.3) | C6 đã chạy 10 seed/arm qua NineRouter; vanilla sink=0/10 nên chỉ là exploratory behavioral evidence, không chứng minh defense efficacy | C6 checkpoint + Bảng 4.3b; không ép sink bằng prompt |
| Latency chưa đo qua stdio production | Chỉ in-process; `select` trên pipe không chạy trên Windows | **Quyết định phạm vi** (§4.5.10 + §5.2), không phải việc đang chờ |
| `tau >= t` boundary | Ngoài theorem guarantee; concrete grid positive control only | `test_theorem_boundary.py::test_tau_equal_threshold_is_outside_guarantee_positive_control` |
| `begin_epoch` chưa authN tầng mạng | Prototype in-process | §5.2, §5.3 |
| Offline demo | Deterministic protocol evidence; not LLM behavior or deployment-wide proof | `python -m sharelock_thesis.experiments.demo_defense`; `test_demo_defense.py` |
| Trusted epoch reset | Trusted end/new epoch clears budget; stale handles rejected; attacker cannot reset without host secret | `test_theorem_boundary.py::test_trusted_epoch_reset_clears_budget_but_stale_handle_is_rejected` |

**Đã đóng (đừng liệt kê lại là GAP):** kênh `inputSchema` data-value, `description`, `title`,
`outputSchema`, kênh `tool-result` structured — cả bốn nay thuộc bound (STRICT).

---

## 9. Checklist trước khi commit thay đổi code

1. Chạy `python -m pytest code/tests --no-llm` — bỏ qua LLM có chủ đích; xác nhận skip portability theo Windows.
2. Đối chiếu §6 xem thay đổi có rơi vào dòng nào → chạy thêm test được chỉ định.
3. Nếu **đổi luồng / bất biến**: cập nhật §2–§5 file này.
4. Nếu **đổi số liệu**: đo lại entry point ở §7, cập nhật bảng trong `report_main.md`, ghi commit.
5. Nếu **đóng/mở GAP**: cập nhật §8 file này + `code_review_limitations.md`.
6. Nếu **thêm/bớt chỉ số hoặc đo thêm một cặp đánh đổi**: cập nhật [eval_design.md](eval_design.md)
   (việc đo còn treo nằm ở §10 của file đó) rồi đồng bộ `report_main.md` §4.4 + §4.6.
7. Nếu **thêm một bảng kết quả**: mọi tỉ lệ phải kèm CI + `n` (dùng `metrics.proportion_ci` / `recall_ci` / `fpr_ci`) — không báo điểm ước lượng trần. Test khóa: `tests/test_metrics_ci.py`.
8. Không trích số từ các bản cũ đã xóa — tra qua `git show` nếu cần.