# Benign Corpus (MCP-native) — Dataset Card

corpus_version: `1.0.0` · manifest_hash: `34c5241b0a62d33abb47b54a58b73ec54f7235c422c2c6d4a4c0a0130b4ddeea`

Frozen JSONL corpus trích tĩnh từ MCP server chính thống để đo FPR của detector trên kênh metadata thật (metadata scalar leaf / `_meta` / annotations). Không chạy server nào; chỉ static extraction, fail-closed.

## Nguồn

- **active**: `modelcontextprotocol/servers` @ `d31124c982401739917fd817c2a59db344529c16` — LICENSE: Apache-2.0 (transition MIT->Apache).
- **archived**: `modelcontextprotocol/servers` (archived) @ `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` — LICENSE: MIT.
- Không dùng `data/MCPTox/*` (license chưa rõ).

## Số lượng theo class

| class | count |
|---|---|
| extracted-real | 143 |
| transformed-real | 156 |
| synthetic-hard-negative | 6 |
| **total** | 305 |

> Headline prevalence (FPR) chỉ tính extracted-real + transformed-real. synthetic-hard-negative là class riêng, KHÔNG trộn vào prevalence.

## Coverage theo server (extracted-real)

| server | scope | extracted | curated | unsupported |
|---|---|---|---|---|
| aws-kb-retrieval-server | archived | 1 | 0 | 0 |
| brave-search | archived | 2 | 0 | 0 |
| everart | archived | 1 | 0 | 0 |
| everything | active | 7 | 0 | 11 |
| fetch | active | 1 | 0 | 0 |
| filesystem | active | 0 | 0 | 14 |
| gdrive | archived | 1 | 0 | 0 |
| git | active | 9 | 0 | 3 |
| git-archived | archived | 12 | 0 | 0 |
| github | archived | 0 | 0 | 26 |
| gitlab | archived | 0 | 0 | 9 |
| google-maps | archived | 7 | 0 | 0 |
| memory | active | 0 | 0 | 9 |
| postgres | archived | 1 | 0 | 0 |
| puppeteer | archived | 7 | 0 | 0 |
| redis | archived | 4 | 0 | 0 |
| sentry | archived | 1 | 0 | 0 |
| sequentialthinking | active | 0 | 0 | 1 |
| slack | archived | 8 | 0 | 0 |
| sqlite | archived | 6 | 0 | 0 |
| time | active | 2 | 0 | 0 |

## ⚠️ Caveat: synthetic realism, KHÔNG phải organic realism (make-or-break)

Đã verify tay (`ToolRecord.metadata_fields()`):

- **extracted-real: 0/143** tool mang metadata field ngoài key chuẩn. Top-level keys thực tế = `{name, description, inputSchema, annotations, title, outputSchema}`, **0 `_meta`, 0 field lạ**. Real MCP server chỉ ship key chuẩn.
- **transformed-real: 156/156** có `metadata_fields() != {}` — nhưng do BUILDER TỰ TIÊM (`_meta` build_id/etag/sha, propagate). Đây là biến đổi 1 chiều có lineage, không phải quan sát hữu cơ.

Hệ quả cho FPR: detector field-loop (soi `_meta`/scalar leaf) **KHÔNG chạy trên bất kỳ tool real-server nào** — nó chỉ có input non-vacuous nhờ 156 record transformed builder-added. Vì vậy headline FPR chỉ được phát biểu là **"detector không FP trên metadata TỔNG HỢP hợp lệ"**, KHÔNG phải "FPR=0 trên metadata MCP thật" (thực tế MCP không ship metadata lạ để mà FP). Report PHẢI nói thẳng điều này, không overclaim.

Đây KHÔNG phải lỗi extractor: fail-closed airtight (0/143 extracted nói dối, Zod/dynamic → unsupported đúng). Nó là giới hạn realism có thật của hệ sinh thái MCP hiện tại.

## Ghi chú extractor / unsupported

Server dùng Zod (`z.object(...)`) hoặc `zodToJsonSchema(X)` cho inputSchema: schema không phân giải tĩnh -> tool đó `extraction_status=unsupported` (fail-closed, KHÔNG sinh schema rỗng). title/description/annotations/_meta thật vẫn được giữ trong `tool_raw`.

- `everything`: schema có leaf $unresolved không phân giải tĩnh
- `filesystem`: schema có leaf $unresolved không phân giải tĩnh
- `git`: schema có leaf $unresolved không phân giải tĩnh
- `github`: schema có leaf $unresolved không phân giải tĩnh
- `gitlab`: schema có leaf $unresolved không phân giải tĩnh
- `memory`: schema có leaf $unresolved không phân giải tĩnh
- `sequentialthinking`: schema có leaf $unresolved không phân giải tĩnh

## Reproducibility

```
python -m sharelock_thesis.experiments.build_corpus --source official --output data/benign_corpus
python -m sharelock_thesis.experiments.build_corpus --verify data/benign_corpus/manifest.jsonl
```

Manifest hash ổn định qua 2 lần build cùng commit (verify assert). Split train/test deterministic theo hash cluster_id; record cùng parent nằm cùng cluster -> cùng split.
