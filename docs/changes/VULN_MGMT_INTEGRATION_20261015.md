# 对接漏洞管理系统：接口改造记录（2026-10-15）

分支：`claude/blissful-carson-ywsceh`。依据《AICR 接口改造需求（对接漏洞管理系统）》实现 R1–R7。对接方的使用说明见 [`guides/VULN_MGMT_INTEGRATION.md`](../guides/VULN_MGMT_INTEGRATION.md)，接口定义见 [`api/cicd-openapi.yaml`](../api/cicd-openapi.yaml)。

## 1. 兼容性与变更清单

只新增接口和字段，原有接口的路径、字段含义和状态码不变。

| 类型 | 内容 |
|---|---|
| 新增接口 | `GET /cicd/findings`、`GET /cicd/projects`、`GET /cicd/scans`、`POST/GET /cicd/callbacks`、`PATCH/DELETE /cicd/callbacks/:id`、`POST /cicd/callbacks/:id/test`、`GET /cicd/callbacks/:id/deliveries`、`POST /cicd/deliveries/:id/redeliver`；网页侧 `POST /api-tokens/:id/rotate` |
| 新增权限 | `scan:list`、`callback:manage`（需显式勾选，旧令牌和默认权限不变） |
| 原有接口新增字段 | `GET /cicd/scan/:id`：`project_id`、`repo`、`branch`、`commit`、`normalized_status`、`raw_status`、`trigger_source`、`triggered_by`、`created_at`、`finished_at`、`counts`（`status` 仍是原始状态）。`GET /cicd/scan/:id/findings`：每条记录新增 `finding_id`、`scan_id`、`repo`、`branch`、`commit`、`file`、`line_start`、`line_end`、`rule_id`、`solution`、`first_seen_scan_id`、`last_seen_scan_id`、`status_changed_at`、`reviewed_by`、`review_comment`、`extra`、`unified`；新增参数 `format=unified`。SARIF 结果新增 `partialFingerprints.aicrFindingId/v1`。`POST /cicd/scan` 新增可选 `trigger_source`。 |
| 原有回调 | 改走可靠投递队列（重试、投递记录）；请求体只增加字段；仅按扫描登记的接收方收到的 `status` 仍是原始状态 |
| 原有字段的保留 | 每条发现原有的 `fingerprint`（含行号、按扫描计算）、`status`（open/confirmed/fixed/false_positive/ignored）、`cwe`（字符串）、`confidence`（0–1 小数）、`created_at`/`updated_at`（本条记录的时间）含义不变；统一含义的同名字段放在 `unified` 对象和新接口里 |
| 行为变化 | 所有 `/cicd` 接口按令牌限流（默认 300 次/分钟，≥60，超限 429）；每次调用写审计日志；限定了项目范围的令牌访问范围外扫描返回 403（旧令牌没有项目范围，不受影响） |
| 配置 | `CICD_RATE_LIMIT_PER_MINUTE`（默认 300） |

## 2. 数据库变更

启动时 AutoMigrate 自动完成，无需手工脚本。`findings` 表新增的 `track_id` 列会建索引，发现很多的库首次启动会多花一些时间；之后后台按时间顺序为全部已结束的扫描回填稳定标识，完成后在日志打印 `[FindingTrack] backfilled …`。

| 表 | 变更 |
|---|---|
| `finding_tracks`（新） | 稳定标识与统一字段快照；唯一索引 `(project_id, branch, fingerprint)`；`(updated_at, sync_key)` 复合索引供增量游标 |
| `cicd_callbacks`（新） | 全局/项目级回调；令牌与签名密钥加密存储 |
| `cicd_callback_events`（新） | 事件（`event_id`），`dedupe_key` 唯一，保证同一事件只生成一次 |
| `cicd_callback_jobs`（新） | 每个接收方一条投递任务；`(event_id, target_key)` 唯一，同一 url+token 只发一次 |
| `cicd_callback_deliveries`（新） | 每次尝试一条记录，保留 30 天 |
| `findings` | `track_id` |
| `scan_tasks` | `trigger_source`（默认 web）、`branch`、`commit_sha`、`tracks_synced_at`、`events_emitted_at` |
| `api_tokens` | `project_ids`、`lineage_id`、`rotated_from_id` |

## 3. 实现要点

### R1 稳定标识（`backend/internal/services/findingtrack`）

- 指纹 = `sha256(项目, 规则编号, 规范化路径, 规范化代码片段哈希)`，不含行号和提交号。代码片段规范化会去掉缩进、空行、连续空白以及每行都有的行号前缀。没有代码片段的发现（依赖漏洞等）用函数名、CVE、标题代替。
- 规则编号：工具规则（`matched_rule_code`）优先；模型发现用首个 CWE（`aicr.cwe-89`），比模型生成的标题稳定。
- 同一文件里同一规则命中完全相同的代码多次时，按行号顺序加序号区分，第一处保持原指纹。
- 匹配顺序：已关联 → 指纹完全相同（含已修复和墓碑，复现时沿用原 `finding_id`）→ 同规则同代码但文件路径变了（文件移动/改名）→ 同文件同规则同函数（模型对同一命中的引用略有不同）。后两种只在候选唯一时采用，并更新指纹。
- 状态映射：

  | AICR 记录 | 统一状态 |
  |---|---|
  | `status` 为 `false_positive` 或 `ignored` | `false_positive` |
  | `status` 为 `fixed` | `resolved` |
  | 正式漏洞（与列表、报告同一判定 `scan.FindingIsFormal`） | `confirmed` |
  | 待复核候选 | `candidate` |
  | 自动复核驳回（`verification_status=rejected`） | 已有发现改判为 `false_positive`；从未暴露过的不建发现 |

- 分析员的结论（人工复核、手工发现）优先于之后的自动扫描：误报不会被下一次扫描改回已确认；标为已修复的问题在更新的扫描再次发现时重新打开。误报一定有 `review_comment`：分析员填写的理由（误报原因对话框的原因、名称和说明，或状态接口的 `review_comment` 参数）；未填写时为“人工标记为误报（未填写理由）”；自动驳回取复核结论。
- 已修复：同一分支上一次完整的全量扫描（`full`/`agent`、状态 `completed`、未限定文件）没有再发现，且最近一次发现早于这次扫描。`completed_with_warnings`、增量、失败和取消的扫描不判定已修复。
- `updated_at` 只在导出字段有变化时更新（比较内容哈希），重复同步不会制造“变化”。
- 触发点：扫描结束（先匹配，再发回调，保证接收方收到通知时数据已就绪）；人工改状态、提交误报原因、手工新增/删除发现、删除/恢复项目（即时同步）；后台每分钟补齐历史扫描（升级后自动回填全部已结束扫描）、按 `findings.updated_at` 对账其他代码路径的修改，每 5 分钟把观测全部被删除的问题记为墓碑（恢复时复活），墓碑保留 90 天。

### R2 增量接口（`handlers/cicd_integration_handler.go`）

按 `(updated_at, finding_id)` 键集分页；墓碑不受状态和严重度过滤。令牌的项目范围和用户的项目权限都以子查询限定（软删除的项目仍可见，以便下发墓碑）。

### R3 项目与扫描列表

`trigger_source`：网页（含定时扫描）为 `web`，`/cicd/scan` 默认 `cicd`（可传 `api`），仓库 Webhook 为 `cicd`，续扫任务继承原扫描。扫描状态规范化为 queued/running/completed/failed/cancelled（`paused` 计为 running，`completed_with_warnings` 计为 completed）。分支在入队时记录，提交号取请求的 `head_sha`、入队时固定的远端提交或扫描快照。

### R4–R6 回调（`handlers/cicd_callback_delivery.go`、`cicd_callbacks_api.go`）

- 事件在扫描结束时生成；后台每分钟补发完成钩子没覆盖到的扫描（如排队中被取消的扫描）。升级前已经结束的扫描不补发。回调只接收其创建之后发生的事件。
- 回调归属令牌“血缘”：轮换出的新令牌与旧令牌共用 `lineage_id`，可继续管理同一批回调；投递时用血缘中最新的有效令牌判断项目可见性，令牌全部失效后不再投递。
- 投递任务持久化在数据库，进程重启不丢；worker 每 5 秒领取到期任务（领取有 2 分钟租约），并发 8。
- 连接时再次检查目标地址（DNS 变化、重定向也不能落到回环或链路本地地址）。
- `finding.updated`：每分钟按项目合并状态变化（不含首次出现），最多 100 个 `finding_id`。

### R7 令牌

统一的令牌主体（用户、权限、项目范围）贯穿所有 `/cicd` 接口；新接口 401/403 分离并使用统一错误格式。轮换接口生成继承权限与项目范围的新令牌，旧令牌在宽限期（默认 7 天，0 表示立即停用）后过期。

## 4. 验证

- 单元测试：`findingtrack/identity_test.go`（指纹不随行号/缩进/行号前缀变化、序号、规则编号、CWE、状态映射、仓库地址脱敏），`handlers/vuln_integration_test.go`（签名与 5 分钟时效、限流窗口、游标、Retry-After、原回调状态、状态规范化、新权限需显式授予、地址规则）。
- PostgreSQL 集成测试 `handlers/vuln_integration_pg_test.go`，设置 `AICR_TEST_DATABASE_URL` 后运行（CI 无数据库时自动跳过）：

  | 联调场景 | 测试 |
  |---|---|
  | 1 系统发起扫描并带回调 | `TestPGCallbacksDeliverRetryAndSign`（按扫描回调，保留原状态语义） |
  | 2 网页发起扫描 | `TestPGCallbacksDeliverRetryAndSign`、`TestPGListingsAndTokenPermissions` |
  | 3 接收方宕机 | `TestPGCallbacksDeliverRetryAndSign`（503 后重试成功，event_id 不变；400 只发一次并记为 failed；补发新增记录） |
  | 4 误报改判 | `TestPGFindingIdentityLifecycle` |
  | 5 代码位置变化 | `TestPGFindingIdentityLifecycle` |
  | 6 分页一致性 | `TestPGIncrementalPagingNeitherLosesNorRepeats` |
  | 7 权限不足 | `TestPGListingsAndTokenPermissions` |
  | 8 签名校验 | `TestPGCallbacksDeliverRetryAndSign`、`TestCallbackSignatureVerification` |
  | 9 删除同步 | `TestPGFindingIdentityLifecycle`、`TestPGBackgroundMaintenance` |

  另有：已修复判定与复现、增量扫描不判定修复、项目范围令牌、审计日志不含令牌明文、令牌轮换后管理回调、`finding.updated` 合并、历史回填/对账/墓碑复活/漏发扫描补发。
- 性能：3000 条发现中取一页 500 条约 40 ms（要求 ≤2 秒）；一次扫描 2000 条发现的匹配约 4 秒。

```bash
AICR_TEST_DATABASE_URL='postgres://postgres@localhost:5432/aicr_test?sslmode=disable' go test ./internal/handlers -run 'PG' -v
```

## 5. 已知限制

- 稳定标识按“项目 + 分支”划分；同一问题在不同分支上是不同的 `finding_id`。
- 模型发现的稳定性取决于模型给出的规则（CWE）和代码片段；两者都变时会被视为新问题（旧问题在下一次完整全量扫描后判定为已修复）。
- 升级前已经结束的扫描不补发回调；它们的发现会回填到增量接口。
- 限流计数在进程内存中，适用于当前的单实例部署。

## 6. 需求文档第 12 节问题的回答

1. **现有 findings 接口的实际字段**：每条记录是一条发现的完整记录：`id`、`created_at`、`updated_at`、`scan_task_id`、`project_id`、`file_path`、`line_number`、`end_line`、`column_start`、`column_end`、`severity`、`dimension`、`category`、`title`、`vulnerability_type`、`scanner`、`description`、`function_name`、`class_name`、`data_flow`、`source`、`sink`、`dataflow_path`、`source_variable`、`code_snippet`、`code_context`、`function_code`、`function_start_line`、`function_end_line`、`function_source_status`、`function_source_reason`、`suggestion`、`fix_code`、`fix_description`、`poc`、`has_poc`、`poc_code`、`poc_description`、`poc_steps`、`cwe`、`cve`、`status`、`confidence`、`is_verified`、`verification_status`、`verification_reason`、`verification_method`、`verification_result`、`verified_at`、`ai_explanation`、`xai_what`、`xai_why`、`xai_how`、`xai_impact`、`matched_rule_code`、`matched_pattern`、`cvss_score`、`cvss_vector`、`references`、`tags`、`finding_metadata`、`fingerprint`、`chain_nodes`、`evidence_json`、`evidence_grade`、`missing_evidence`、`confidence_tier`。对照 R1：原来缺 `finding_id`、`repo`、`branch`、`commit`、`scan_id`、首次/最近发现扫描、`rule_id`（只有工具发现有 `matched_rule_code`）、`solution`（对应 `suggestion`）、`status_changed_at`、审核人和意见；`cwe` 是字符串、`confidence` 是 0–1 小数、`status` 取值不同。现已全部补齐（见第 1 节）。
2. **原有稳定标识**：没有。原 `fingerprint` 由漏洞类型、路径、行号、函数名和代码片段生成，只在单次扫描内去重，代码移动后就会变化。现由 `finding_tracks` 提供跨扫描的 `finding_id`。
3. **状态取值与映射**：`status` 取值 open/confirmed/fixed/false_positive/ignored，另有 `verification_status`（unverified/confirmed/rejected/needs_review/not_required）和 `confidence_tier`。映射见第 3 节 R1 表格。
4. **项目、仓库、分支的关系**：一个项目有一个主仓库（`repo_url`）和一个分支（`repo_branch`），可附加多个仓库；扫描针对项目当前分支（CI 可通过 `head_ref` 指定），上传源码的项目没有远端仓库（`repo` 为项目名）。发现的稳定标识按“项目 + 分支”划分。
5. **现有回调的请求体与请求头**：改造前请求体为 `scan_id`、`project_id`、`status`、`scan_type`、`total_files`、`scanned_files`、`findings`、`summary`（各严重度数量）、`started_at`、`completed_at`、`error`；请求头为 `Content-Type: application/json`、`User-Agent: AICR-CICD-Callback/1.0`，登记了令牌时加 `Authorization: Bearer <token>` 和 `X-AICR-Callback-Token`。改造后保留以上全部字段与请求头，并增加 `event_id`、`event`、`occurred_at`、`repo`、`branch`、`commit`、`trigger_source`、`raw_status`、`counts`、`confirmed_count`、`candidate_count` 以及 `X-AICR-Event-Id`、`X-AICR-Event`、`X-AICR-Delivery-Id` 请求头（全局/项目回调另有签名头）。
6. **令牌权限的实现**：`api_tokens.scopes` 保存权限数组（JSON），按接口逐个校验；本次新增 `scan:list`、`callback:manage`、项目范围、令牌血缘与轮换。
7. **排期**：R1–R7 已在本分支一次完成，可按需求文档建议的批次分批上线（第一批只需对接 `GET /cicd/findings` 与新增字段）。
