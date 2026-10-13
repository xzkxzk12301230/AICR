# 评测与回归门禁

AICR 的检测质量用标注集衡量：每条标注是“应报告 / 不应报告”的一个源码位置。改提示词、规则、判定逻辑之前先建基线，改完后在同一标注集、同一源码版本上比较。

## 1. 标注集格式

项目详情页“导入评估标注集”与 `cmd/evalgate -labels-format` 支持：

| 格式 | 用途 |
|---|---|
| `owasp_benchmark_csv` | OWASP Benchmark 的 expectedresults CSV |
| `fix_pairs_json` | 修复对：修复前提交为正例，修复后提交为负例 |
| `fix_pairs_csv` | 修复对的表格形式，列名兼容 CVEfixes 导出、Vul4J 风格 CSV（`cve_id`、`cwe_id`、`parent_commit`、`fix_commit`、`old_path`、`new_path`、`line` 等） |
| `audit_labels` | 人工审计报告：JSON 或带表头 CSV（`file_path,line,cwe,expectation,title`） |

规则：每条标注必须有具体行号（或入口与执行点锚点），整文件标注会被拒绝并给出警告。修复对 CSV 缺少修复后行号时，沿用修复前的行号。

### 公开数据集

- **OWASP Benchmark（Java）**：直接导入 expectedresults CSV。
- **CVEfixes**：`scripts/benchmarks/cvefixes_to_fix_pairs.py CVEfixes.db --language Java > pairs.csv`，每个变更文件一行，行号取解析后 diff 中第一条删除行。脚本按公开表结构编写，使用前请用 `sqlite3 CVEfixes.db .schema` 核对列名。
- **Vul4J 等修复提交 CSV**：只要包含修复提交号与文件/行列，可直接按 `fix_pairs_csv` 导入；列名不同时先改表头。
- **对抗样本**：`backend/internal/services/scan/testdata/adversarial/labels.json`，覆盖面向审计模型的注释、空操作净化函数、恒真校验、被注释掉的鉴权注解、Trojan Source，以及干净的对照样本。

导入的标签只用于评测，不进入扫描提示词、判定缓存或误报抑制。

## 2. 可复现的扫描：录制与回放

```bash
AICR_LLM_REPLAY_MODE=record_missing AICR_LLM_REPLAY_DIR=/data/llm-replay  # 首次：录制
AICR_LLM_REPLAY_MODE=replay        AICR_LLM_REPLAY_DIR=/data/llm-replay  # 之后：禁止任何实时调用
```

回放的键包含完整请求消息和采样温度。提示词改动会产生新的键：`replay` 模式下直接失败，`record_missing` 模式下只为新键调用模型。

## 3. evalgate

```bash
cd backend
go run ./cmd/evalgate -labels labels.csv -findings export/findings.json -out baseline.json            # 建基线
go run ./cmd/evalgate -labels labels.csv -findings export/findings.json -baseline baseline.json       # 比较
```

退出码：0 通过，1 回归，2 输入错误。

| 指标 | 含义 | 门禁参数（默认值） |
|---|---|---|
| `confirmed_recall` / `candidate_recall` | 正式/候选召回率 | `-max-confirmed-recall-drop 0.02`、`-max-candidate-recall-drop 0.02` |
| `labeled_precision` | 已标注范围内的准确率 | `-max-precision-drop 0.02` |
| `confirmed_negative_regressions` | 被正式报告的已知负例 | `-max-new-confirmed-negatives 0` |
| `by_taxonomy.*.confirmed_recall` | 单类别召回率（≥5 个正例的类别） | `-max-taxonomy-recall-drop 0.05` |
| `funnel.pending_rate` | 停留在待复核的正例比例 | `-max-pending-rate-increase 0.05` |
| `efficiency.tokens_per_confirmed_true_positive` | 每个已确认真阳性的 token 消耗 | `-max-tokens-per-tp-increase`（默认 0，不检查） |
| `efficiency.seconds_per_confirmed_true_positive` | 每个已确认真阳性的扫描耗时 | 仅报告 |
| `stability.confirmed_jaccard` | 同一提交两次扫描的正式发现重合度 | `-min-stability-jaccard`（默认 0，不检查）、`-max-stability-drop 0.05` |
| `stability.case_agreement` | 两次扫描对每条标注的结论一致的比例 | 仅报告 |

稳定性需要对同一提交扫两次，第二次的导出用 `-repeat-findings` 传入。两条发现视为同一条的条件：文件、漏洞类别相同，行号相差不超过 3。成本指标需要导出中带 `task_summary.json`（`-task`），其中的 `llm_usage` 与起止时间来自扫描任务。

## 4. CI

`.github/workflows/ci.yml` 在每个 PR 上运行：

- 后端：gofmt、`go vet`、`go test`，以及用 `backend/testdata/evalgate/` 中的夹具跑一次 evalgate。已提交的 `baseline.json` 由当前版本生成；指标结构发生不兼容变化时这一步会失败，需要有意识地重新生成基线。
- 前端：`npm ci`、类型检查、ESLint、`node --test`、生产构建。
- 脚本：shell 与 Python 语法检查。

真实模型的回归（扫描标注集 → evalgate 对比）需要数据库、沙箱与录制好的模型响应，不在 PR CI 中运行。建议在发布前用回放目录执行一次第 2、3 节的流程。
