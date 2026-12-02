/**
 * Standalone offline runner invoking verbatim source modules of:
 *   1. mcp-bastion v1.5.1 (src/security/correlation.ts :: scanToolSet,
 *                          src/security/poisoning.ts   :: scanTool)
 *   2. Ruflo ADR-320 commit 27410d4 (mcp-composition-inspector.ts :: inspectToolComposition)
 *
 * Usage: bun run run_oss_cross_tool.ts <input_snapshots.json> <output_raw.json>
 */
import { readFileSync, writeFileSync } from "node:fs";
import { scanToolSet } from "../../../external/mcp-bastion-1.5.1/src/security/correlation.ts";
import { scanTool } from "../../../external/mcp-bastion-1.5.1/src/security/poisoning.ts";
import {
  inspectToolComposition,
  type McpToolDescriptor,
} from "../../../paper/mcp-composition-inspector.ts";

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

  // 1a. mcp-bastion v1.5.1 — cross-tool correlation module alone (scanToolSet)
  const bastionCorrFindings = scanToolSet(rawTools);

  // 1b. mcp-bastion v1.5.1 — per-tool description/title scanner (scanTool)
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

  // 2. Ruflo ADR-320 v2 — SimHash + low-population 5-word shingle inspector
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
