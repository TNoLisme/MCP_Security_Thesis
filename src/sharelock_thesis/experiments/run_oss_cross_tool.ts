/**
 * Chạy đối sánh offline bằng mã nguồn mcp-bastion v1.5.1 và Ruflo ADR-320.
 * Nhận tệp ảnh chụp JSON, ghi kết quả từng bộ phát hiện ra JSON.
 * Chạy: bun run run_oss_cross_tool.ts <input_snapshots.json> <output_raw.json>
 */
import { readFileSync, writeFileSync } from "node:fs";
import { scanToolSet } from "../../../third_party/oss_baselines/mcp-bastion-1.5.1/src/security/correlation.ts";
import { scanTool } from "../../../third_party/oss_baselines/mcp-bastion-1.5.1/src/security/poisoning.ts";
import {
  inspectToolComposition,
  type McpToolDescriptor,
} from "../../../third_party/oss_baselines/ruflo/mcp-composition-inspector.ts";

interface SnapshotItem {
  id: string;
  group: string;
  phase: "pre" | "post" | "benign" | "positive_control";
  tools: Record<string, unknown>[];
}

interface InputPayload {
  items: SnapshotItem[];
}

const [, , inPath, outPath] = process.argv;
if (!inPath || !outPath) {
  console.error("Usage: bun run run_oss_cross_tool.ts <input.json> <output.json>");
  process.exit(1);
}

const payload = JSON.parse(readFileSync(inPath, "utf-8")) as InputPayload;
const results = payload.items.map((item) => {
  const rawTools = item.tools as any[];

  // 1a. Chạy phát hiện tương quan liên công cụ của mcp-bastion.
  const bastionCorrFindings = scanToolSet(rawTools);

  // 1b. Kiểm tra mô tả và tiêu đề của từng công cụ bằng mcp-bastion.
  const bastionPerToolFindings: { tool: string; rule: string; severity: string }[] = [];
  for (const t of rawTools) {
    const tf = scanTool(t, true);
    for (const f of tf) {
      bastionPerToolFindings.push({
        tool: String(t?.name ?? ""),
        rule: f.rule,
        severity: f.severity,
      });
    }
  }

  // 2. Chuyển dữ liệu sang định dạng Ruflo rồi kiểm tra cấu trúc liên công cụ.
  const rufloTools: McpToolDescriptor[] = rawTools.map((t) => ({
    name: String(t?.name ?? ""),
    description: String(t?.description ?? ""),
  }));
  const rufloRes = inspectToolComposition(rufloTools);

  return {
    id: item.id,
    group: item.group,
    phase: item.phase,
    n_tools: rawTools.length,
    bastion_correlation_flagged: bastionCorrFindings.length > 0,
    bastion_correlation_rules: bastionCorrFindings.map((f) => f.rule),
    bastion_per_tool_flagged: bastionPerToolFindings.length > 0,
    bastion_per_tool_rules: [...new Set(bastionPerToolFindings.map((f) => f.rule))],
    bastion_combined_flagged:
      bastionCorrFindings.length > 0 || bastionPerToolFindings.length > 0,
    ruflo_v2_flagged: rufloRes.findings.length > 0,
    ruflo_v2_findings_count: rufloRes.findings.length,
    ruflo_v2_sample_reasons: rufloRes.findings.slice(0, 3).map((f) => f.reason),
  };
});

writeFileSync(outPath, JSON.stringify({ results }, null, 2), "utf-8");
console.log(`Processed ${results.length} snapshots -> ${outPath}`);
