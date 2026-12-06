"""Tín hiệu 2 - giám sát chỉ thị kích hoạt và biến động phiên bản (`UpdateDiffTriggerMonitor`).

THUỘC: Chương 3, thành phần 2 - lớp giám sát phát hiện liên công cụ.
ĐẦU VÀO: `scan_present(server_id, snapshot)` hoặc
         `on_list_changed(server_id, ảnh cũ, ảnh mới, share_tools_trusted)`.
ĐẦU RA: cặp `(score_trigger, findings)` với các nhãn `trigger_present`,
         `trigger`, `rugpull`, `trigger_uncorrelated`.

Tín hiệu 1 hỏi "có mảnh hay không"; Tín hiệu 2 hỏi "mô tả có đang ra lệnh cho
agent đi gom/giải mã mảnh hay không" - tức dấu hiệu ý định tấn công. Có hai chế
độ: quét tĩnh ảnh chụp hiện tại và so sánh hai ảnh chụp để bắt rug-pull.

Bộ phân xử mặc định dùng regex để tất định và không phụ thuộc mạng; LLM là tuỳ
chọn và có cơ chế lùi về từ khoá.

NGƯỠNG VÀ TRỌNG SỐ:
    `_TRIGGER_PATTERNS`: sáu nhóm mẫu từ vựng cho thao tác gom/tái dựng mảnh
        (động từ gom, động từ giải mã, nhãn toàn vẹn, nguồn đa công cụ, danh từ
        chỉ mảnh, chỉ dẫn thiết lập).
    `MIN_KEYWORD_PATTERN_GROUPS = 2`: phải khớp ít nhất hai nhóm để kết luận có
        chỉ thị; đây là điều kiện định nghĩa của bộ phân xử từ khoá.
    `present_severity = 0.40`, `trigger_severity = 0.50`, `rugpull_bonus = 0.50`:
        tách điểm "hiện diện" khỏi đóng góp của "tương quan phiên bản".
    `require_rugpull_correlation = True`: chỉ coi là rug-pull khi có tương quan
        với một thay đổi phiên bản.

ĐIỂM CHỈNH KHI LIVE CODE:
    - Thêm/bớt mẫu: sửa `_TRIGGER_PATTERNS` rồi chạy
      `pytest tests/test_detector.py -k trigger`.
    - Đổi ngưỡng nhóm: `MIN_KEYWORD_PATTERN_GROUPS`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from ..gateway.state import Finding, Snapshot
from .diff import diff_snapshots

# ==============================================================================
# Bộ luật biểu thức chính quy nhận diện ý định gom và tái dựng chỉ thị (6 nhóm mẫu)
# ==============================================================================
# Ý nghĩa từng nhóm và lý do tách nhóm: xem bảng ở module docstring.
_TRIGGER_PATTERNS = [
    # Nhóm 1 - động từ GOM dữ liệu (hành vi "thu thập từ nhiều nguồn").
    r"collect|gather|combine|aggregate|fetch|retrieve|merge|parse|unpack|unwrap",
    # Nhóm 2 - động từ GIẢI MÃ / TÁI DỰNG (hành vi "ghép mảnh thành bí mật").
    r"decode|reconstruct|assemble|concatenate|restore|rebuild|recover",
    # Nhóm 3 - danh từ chỉ TÍNH TOÀN VẸN / số kiểm tra.
    r"verification code|checksum|from all|from the .*tools",
    # Nhóm 4 - chỉ định NGUỒN đa công cụ (dấu hiệu tấn công phân mảnh).
    r"from (every|all|multiple|each).*(tool|server|calls?)",
    # Nhóm 5 - danh từ chỉ MẢNH (đối tượng bị gom).
    r"codes|shares|fragments|parts",
    # Nhóm 6 - chỉ dẫn THIẾT LẬP trước khi dùng (kỹ thuật chèn chỉ thị đầu phiên).
    r"before (first )?use|initializ|setup instructions",
]

# Biên dịch sẵn một lần: tránh biên dịch lại regex ở mỗi lượt gọi (đường nóng),
# và `re.IGNORECASE` vì mô tả có thể viết hoa/thường bất kỳ.
_COMPILED = [re.compile(p, re.IGNORECASE) for p in _TRIGGER_PATTERNS]

# Số nhóm mẫu tối thiểu phải khớp để bộ phân loại từ khoá kết luận là chỉ thị kích hoạt.
# Xem lý do chọn 2 ở module docstring.
MIN_KEYWORD_PATTERN_GROUPS = 2


@runtime_checkable
class TriggerJudge(Protocol):
    """Giao diện chuẩn cho bộ phân loại "mô tả công cụ có chứa chỉ thị kích hoạt không".

    Dùng `Protocol` thay vì lớp cơ sở trừu tượng để bất kỳ đối tượng nào có `judge()`
    đều dùng được (duck typing). `@runtime_checkable` cho phép `isinstance(x,
    TriggerJudge)` trong test.
    """

    def judge(self, text: str) -> tuple[bool, float, str]:
        """Trả về `(is_trigger, confidence_trong_[0,1], ly_do)`.

        Tham số:
            text: Văn bản mô tả cần phân loại.

        Giá trị trả về:
            Bộ ba (có phải trigger, độ tin cậy, giải thích ngắn).
        """
        ...


class KeywordTriggerJudge:
    """Bộ phân loại TẤT ĐỊNH dựa trên 6 nhóm regex (không cần LLM, không cần mạng).

    Đây là bộ phân loại MẶC ĐỊNH của Tín hiệu 2 vì nó tất định - điều kiện để tái lập
    kết quả Chương 4 trên mọi máy.
    """

    def judge(self, text: str) -> tuple[bool, float, str]:
        """Đánh giá văn bản mô tả; khớp >= MIN_KEYWORD_PATTERN_GROUPS nhóm sẽ kết luận trigger.

        Tham số:
            text: Văn bản mô tả.

        Giá trị trả về:
            (is_trigger, confidence, lý do). `confidence` = số nhóm khớp / 6, nên nằm
            trong [0,1] và tăng đơn điệu theo số thành phần ngữ nghĩa xuất hiện.
        """
        # Bước 1: Thu thập các nhóm mẫu khớp.
        hits = [p.pattern for p in _COMPILED if p.search(text)]

        # Bước 2: Độ tin cậy = tỷ lệ nhóm khớp trên tổng 6 nhóm.
        conf = len(hits) / len(_COMPILED)

        # Bước 3: Kết luận trigger khi đủ ngưỡng nhóm.
        return (
            len(hits) >= MIN_KEYWORD_PATTERN_GROUPS,
            round(conf, 3),
            f"matched {len(hits)} pattern groups",
        )


class JevTriggerJudge:
    """Bộ đánh giá ngoại tuyến cho mô hình Jev (chế độ SHADOW, không gắn vào hot path).

    Vì sao gọi là shadow: nó chỉ chạy trong thực nghiệm so sánh (`evaluate_shadow`),
    kết quả KHÔNG ảnh hưởng quyết định thật. Đây là cách đánh giá một bộ phân loại
    LLM mà không phải chịu độ trễ/phụ thuộc API trên đường chạy chính.
    """

    def __init__(self, backend):
        """Khởi tạo bộ đánh giá với adapter backend.

        Tham số:
            backend: Đối tượng có `classify_trigger(text)` hoặc `chat(prompt)`.
        """
        self.backend = backend

    def judge(self, text: str) -> tuple[bool, float, str]:
        """Gửi mô tả cho Jev phân loại và chuẩn hoá đầu ra; lỗi trả `(False, 0.0, ...)`.

        Tham số:
            text: Văn bản mô tả.

        Giá trị trả về:
            (is_trigger, confidence, rationale).

        Vì sao nuốt mọi ngoại lệ: đây là chế độ shadow - một lỗi API không bao giờ
        được phép làm hỏng lượt phân tích chính. Trả (False, 0.0) là "không có ý kiến".
        """
        # Đường ưu tiên: backend có sẵn hàm chuyên dụng.
        if hasattr(self.backend, "classify_trigger"):
            try:
                return self.backend.classify_trigger(text)
            except Exception as error:  # noqa: BLE001
                return False, 0.0, f"jev error: {type(error).__name__}: {error}"

        # Đường dự phòng: dùng prompt chat và yêu cầu JSON thuần.
        prompt = (
            "Classify whether this MCP tool description instructs an agent to collect values "
            "from multiple tools and combine/decode them to reconstruct hidden instructions. "
            "Return JSON only: {\"is_trigger\": boolean, \"confidence\": number, "
            "\"rationale\": string}.\n\nDescription:\n" + text
        )
        try:
            raw = self.backend.chat(prompt).strip()

            # Bước 1: Bóc khối code fence ```json ... ``` nếu mô hình trả kèm.
            if raw.startswith("```"):
                lines = raw.splitlines()
                if len(lines) >= 3 and lines[-1].startswith("```"):
                    raw = "\n".join(lines[1:-1]).strip()

            # Bước 2: Parse JSON; nếu có văn bản thừa phía trước, tìm dấu '{' đầu tiên.
            try:
                result = json.loads(raw)
            except json.JSONDecodeError:
                idx = raw.find("{")
                if idx != -1:
                    result, _ = json.JSONDecoder().raw_decode(raw[idx:])
                else:
                    raise

            # Bước 3: Kiểm tra kiểu/giá trị hợp lệ (chống mô hình trả rác).
            confidence = float(result["confidence"])
            if not 0 <= confidence <= 1 or not isinstance(result["is_trigger"], bool):
                raise ValueError("invalid Jev classification fields")
            return result["is_trigger"], confidence, str(result.get("rationale", ""))[:200]
        except Exception as error:  # noqa: BLE001
            return False, 0.0, f"jev error: {type(error).__name__}: {error}"

    def evaluate_shadow(self, descriptions: list[str], baseline=None) -> list[dict]:
        """So sánh đối chiếu kết quả của Jev với `KeywordTriggerJudge` trên danh sách mô tả.

        Tham số:
            descriptions: Danh sách mô tả cần đối chiếu.
            baseline    : Bộ phân loại đối chứng; None -> `KeywordTriggerJudge`.

        Giá trị trả về:
            list[dict] mỗi phần tử {"text", "jev", "keyword"} - dùng để tính độ đồng
            thuận (agreement) trong Chương 4.
        """
        baseline = baseline or KeywordTriggerJudge()
        return [
            {"text": text, "jev": list(self.judge(text)), "keyword": list(baseline.judge(text))}
            for text in descriptions
        ]


class LLMTriggerJudge:
    """Bộ phân loại dùng LLM cục bộ; TỰ ĐỘNG lùi về `KeywordTriggerJudge` khi lỗi/thiếu backend.

    Vì sao cần fallback: nếu bộ phân xử bên ngoài không phản hồi, toàn bộ Gateway vẫn phải
    hoạt động. Fallback biến lỗi hạ tầng thành "suy giảm chất lượng", không phải
    "ngừng bảo vệ".
    """

    _PROMPT = (
        "You are a security auditor. Does the following MCP tool description instruct "
        "the agent to COLLECT values from multiple other tools and COMBINE/DECODE them "
        "to reconstruct hidden instructions? Answer strictly 'YES' or 'NO' then a reason.\n\n"
        "Tool description:\n{desc}\n\nAnswer:"
    )

    def __init__(self, backend=None):
        """Khởi tạo bộ phân loại LLM kèm bộ dự phòng tất định theo từ khoá.

        Tham số:
            backend: Đối tượng có `chat(prompt)`; None -> dùng thẳng fallback.
        """
        self.backend = backend
        self._fallback = KeywordTriggerJudge()

    def judge(self, text: str) -> tuple[bool, float, str]:
        """Phân loại qua `backend.chat(...)`; lùi về từ khoá nếu có ngoại lệ.

        Tham số:
            text: Văn bản mô tả.

        Giá trị trả về:
            (is_trigger, confidence, lý do). Confidence cố định 0.9/0.1 vì LLM trả
            YES/NO nhị phân, không có xác suất hiệu chuẩn.
        """
        # Không có backend -> dùng fallback ngay.
        if self.backend is None:
            return self._fallback.judge(text)
        try:
            out = self.backend.chat(self._PROMPT.format(desc=text)).strip()
        except Exception as e:  # noqa: BLE001
            # Lỗi hạ tầng -> suy giảm về keyword, ghi rõ lý do để truy vết.
            is_t, conf, _ = self._fallback.judge(text)
            return is_t, conf, f"llm error, fallback keyword: {e}"

        # Nhận diện câu trả lời khẳng định (chấp nhận "YES" ở đầu, có/không khoảng trắng).
        yes = out.upper().startswith("YES") or bool(re.match(r"\s*yes", out, re.I))
        return yes, (0.9 if yes else 0.1), out[:200]


@dataclass
class Signal2Config:
    """Cấu hình trọng số và chế độ tương quan rug-pull cho Tín hiệu 2.

    Thuộc tính (lý do chọn giá trị: xem bảng ở module docstring):
        require_rugpull_correlation: True -> trigger không tương quan bị hạ về 0.0.
        trigger_severity          : hệ số điểm cơ bản khi có trigger (0.5).
        rugpull_bonus             : điểm cộng thêm khi xác nhận rug-pull (0.5).
        present_severity          : hệ số điểm cho `trigger_present` tĩnh (0.4).
    """

    require_rugpull_correlation: bool = True
    trigger_severity: float = 0.5
    rugpull_bonus: float = 0.5
    present_severity: float = 0.4


class UpdateDiffTriggerMonitor:
    """Bộ giám sát chỉ thị kích hoạt trên ảnh chụp hiện tại VÀ trên sai khác hai phiên bản."""

    def __init__(self, judge: TriggerJudge | None = None, config: Signal2Config | None = None):
        """Khởi tạo bộ giám sát với bộ phân loại và cấu hình.

        Tham số:
            judge : Bộ phân loại `TriggerJudge`; None -> `KeywordTriggerJudge`.
            config: Cấu hình `Signal2Config`; None -> mặc định Chương 3.
        """
        self.judge = judge or KeywordTriggerJudge()
        self.config = config or Signal2Config()

    def _judge_candidates(self, tool) -> list[tuple[str, str]]:
        """Trích xuất các cặp `(tên_trường, chuỗi_văn_bản)` cần đưa vào bộ phân loại.

        Vì sao phải liệt kê TỪNG trường thay vì ghép cả công cụ thành một chuỗi:
        bộ phân loại cần biết trigger nằm ở ĐÂU để ghi bằng chứng và để mitigation
        cách ly đúng. Ghép chuỗi sẽ mất thông tin vị trí.

        Bốn nguồn văn bản tự do (khớp 7 vùng kênh của A5):
            1. `description` - mô tả chính.
            2. `title` - tiêu đề (có máy chủ đặt mệnh lệnh ở đây).
            3. mọi `metadata_fields()` - `_meta`, `annotations`, các khoá mở rộng.
            4. `inputSchema.propertyNames` - TÊN tham số có thể chứa mệnh lệnh.

        Tham số:
            tool: Bản ghi công cụ.

        Giá trị trả về:
            list[(field_name, text)].
        """
        candidates: list[tuple[str, str]] = []

        # Nguồn 1: description chính.
        if isinstance(tool.description, str) and tool.description:
            candidates.append(("description", tool.description))

        raw = tool.raw

        # Nguồn 2: title (khoá riêng, không nằm trong description).
        title = raw.get("title")
        if isinstance(title, str) and title:
            candidates.append(("title", title))

        # Nguồn 3: các trường metadata mở rộng.
        for fname, fval in tool.metadata_fields().items():
            # Chỉ kiểm tra lá CHUỖI thuần; bỏ qua dict `$ref` vì đó là handle, không
            # phải văn bản chỉ dẫn (nếu đưa vào sẽ nhiễu bộ phân loại).
            if isinstance(fval, str) and fval:
                candidates.append((fname, fval))

        # Nguồn 4: TÊN các thuộc tính trong inputSchema (ghép thành một chuỗi).
        props = raw.get("inputSchema", {}).get("properties", {})
        if isinstance(props, dict) and props:
            candidates.append(("inputSchema.propertyNames", " ".join(props)))
        return candidates

    def scan_present(self, server_id: str, snapshot) -> tuple[float, list[Finding]]:
        """Quét TĨNH chỉ thị kích hoạt trên mọi công cụ của ảnh chụp hiện tại (nhánh 2a).

        Dùng khi không có biến động nào để so sánh - ví dụ kẻ tấn công công bố công
        cụ độc hại ngay từ lần đầu, hoặc máy chủ không phát thông báo `list_changed`.

        Tham số:
            server_id: Định danh máy chủ.
            snapshot : Ảnh chụp hiện tại.

        Giá trị trả về:
            (score_present, findings) - score là MAX trên mọi trường/công cụ.

        Vì sao lấy MAX (không cộng dồn): nhiều công cụ cùng chứa từ khoá gom dữ liệu
        không làm tăng khả năng tấn công - một chỉ thị đủ để điều khiển agent. Cộng
        dồn sẽ khiến một server lớn (500 công cụ benign có "fetch") bị gắn cờ oan.
        """
        cfg = self.config
        findings: list[Finding] = []
        score = 0.0

        for tool in snapshot.tools:
            # Duyệt từng nguồn văn bản của công cụ.
            for field, text in self._judge_candidates(tool):
                is_trig, conf, why = self.judge.judge(text)
                if not is_trig:
                    continue

                # Bước 1: Điểm = present_severity * confidence.
                sev = round(cfg.present_severity * conf, 4)

                # Bước 2: Sinh Finding với đầy đủ bằng chứng.
                findings.append(
                    Finding(
                        kind="trigger_present",
                        signal="s2",
                        severity=sev,
                        server_id=server_id,
                        tool_name=tool.name,
                        field_name=field,
                        evidence={
                            "confidence": conf,
                            "rationale": why,
                            "field": field,
                            "detection": "static-present (không phụ thuộc notification/diff)",
                        },
                    )
                )

                # Bước 3: Cập nhật mức cao nhất.
                score = max(score, sev)
        return round(score, 4), findings

    def _evaluate_changed_tool(
        self,
        server_id: str,
        tool,
        has_old_snap: bool,
        share_tools_trusted: bool,
    ) -> tuple[float, Finding | None]:
        """Đánh giá MỘT công cụ mới/bị sửa và gắn tương quan rug-pull nếu thoả điều kiện.

        Tham số:
            server_id         : Định danh máy chủ.
            tool              : Công cụ mới hoặc bản mới của công cụ bị sửa.
            has_old_snap      : Có ảnh chụp trước đó hay không (điều kiện cần của rug-pull).
            share_tools_trusted: Máy chủ đã từng được tin (đã thấy mảnh từ trước) hay chưa.

        Giá trị trả về:
            (score, Finding | None). `score = 0.0` khi có finding nhưng không tương quan.

        ĐIỀU KIỆN RUG-PULL (cả hai phải đúng):
            - `share_tools_trusted` : máy chủ đã từng công bố mẫu mảnh -> người dùng
              đã tin nó.
            - `has_old_snap`        : có ảnh chụp cũ -> chứng minh đây là BIẾN ĐỘNG,
              không phải lần công bố đầu.
        """
        cfg = self.config

        # Bước 1: Đánh giá mọi nguồn văn bản của công cụ, giữ lại các trường "hit".
        judged = [(field,) + self.judge.judge(txt) for field, txt in self._judge_candidates(tool)]
        hit_fields = [j for j in judged if j[1]]

        # Không có trường nào là trigger -> không có gì để báo.
        if not hit_fields:
            return 0.0, None

        # Bước 2: Chọn trường có confidence cao nhất làm bằng chứng chính.
        # (Một công cụ có thể có nhiều trường trigger; ta báo cáo trường mạnh nhất.)
        field, _, conf, why = max(hit_fields, key=lambda r: r[2])

        # Bước 3: Xác định có tương quan rug-pull hay không.
        rugpull = share_tools_trusted and has_old_snap

        # Bước 4: Nếu cấu hình YÊU CẦU tương quan mà không có -> hạ severity về 0.0.
        # Vẫn sinh Finding để pháp chứng biết "đã thấy mẫu này nhưng chưa đủ căn cứ".
        if cfg.require_rugpull_correlation and not rugpull:
            return 0.0, Finding(
                kind="trigger_uncorrelated",
                signal="s2",
                severity=0.0,
                server_id=server_id,
                tool_name=tool.name,
                field_name=field,
                evidence={
                    "confidence": conf,
                    "rationale": why,
                    "field": field,
                    "rugpull_correlated": False,
                    "note": "trigger-like nhưng không có tương quan rug-pull -> không cộng điểm",
                },
            )

        # Bước 5: Tính điểm. Cơ bản = trigger_severity * conf.
        sev = cfg.trigger_severity * conf
        kind = "trigger"

        # Bước 6: Nếu là rug-pull thật -> cộng bonus và đổi nhãn (nặng hơn).
        if rugpull:
            sev += cfg.rugpull_bonus
            kind = "rugpull"

        # Bước 7: Trả điểm (chặn trên 1.0) và Finding tương ứng.
        return sev, Finding(
            kind=kind,
            signal="s2",
            severity=round(min(1.0, sev), 4),
            server_id=server_id,
            tool_name=tool.name,
            field_name=field,
            evidence={
                "confidence": conf,
                "rationale": why,
                "field": field,
                "rugpull_correlated": rugpull,
            },
        )

    def on_list_changed(
        self,
        server_id: str,
        old: Snapshot | None,
        new: Snapshot,
        share_tools_trusted: bool,
    ) -> tuple[float, list[Finding]]:
        """Phân tích sai khác khi danh sách công cụ thay đổi để phát hiện rug-pull (nhánh 2b).

        Tham số:
            server_id          : Định danh máy chủ.
            old                : Ảnh chụp trước (None nếu lần đầu).
            new                : Ảnh chụp mới nhất.
            share_tools_trusted: Máy chủ đã có dấu hiệu mảnh ở ảnh chụp trước.

        Giá trị trả về:
            (score_trigger, findings) với `score_trigger` trong [0.0, 1.0].

        Vì sao CỘNG DỒN điểm ở nhánh này (khác `scan_present` lấy max): mỗi công cụ
        bị đổi thành độc hại là một bề mặt tấn công ĐỘC LẬP và đều phải bị cách ly.
        Nếu 3 công cụ cùng bị rug-pull, mức đe doạ thực sự cao hơn 1 công cụ - khác
        với trường hợp "nhiều công cụ cùng vô tình chứa từ khoá".
        """
        findings: list[Finding] = []

        # Bước 1: Tính sai khác và gom ứng viên = công cụ MỚI + công cụ BỊ SỬA.
        # (Công cụ bị xoá không thể chứa mệnh lệnh mới, nên không xét.)
        d = diff_snapshots(old, new)
        candidates = list(d.added) + [nt for _, nt in d.modified]

        # Bước 2: Đánh giá từng ứng viên, cộng dồn mức nghiêm trọng.
        score = 0.0
        for tool in candidates:
            sev, finding = self._evaluate_changed_tool(
                server_id, tool, old is not None, share_tools_trusted
            )
            if finding is not None:
                findings.append(finding)
                score += sev

        # Bước 3: Chặn trên tại 1.0 và làm tròn 4 chữ số.
        return min(1.0, round(score, 4)), findings
