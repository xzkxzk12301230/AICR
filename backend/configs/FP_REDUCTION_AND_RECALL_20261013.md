# 降低误报与提高检出率：实现记录（2026-10-13）

分支：`claude/gracious-hamilton-ulp4l4`。本文按方案编号说明每项改动、开关与验证方式。所有新增的模型输出仍要经过 Analyzer、盲审 Confirmer 和确定性门禁；新增召回只增加验证工作量，不绕过验证。

## 1. 评测：标注集导入、分阶段漏斗、回归门禁

- 标注导入：`POST /projects/:id/benchmarks/import`，支持 `owasp_benchmark_csv`、`fix_pairs_json`、`audit_labels`（JSON/CSV）。前端在项目详情页提供导入入口。
- 分析员复核自动成为标注：将发现标为“确认”或“误报”时写入 `report` / `not_report` 基准用例，并停用同一发现旧的标注。
- 漏斗指标 `metrics.funnel`：把每个正例/负例归到唯一阶段（未生成、Analyzer 否决、缓存否决、Confirmer 否决、抑制、预算延后、待复核、likely、confirmed 等），并给出 `generation_recall`、`verification_loss_rate`、`pending_rate`。据此判断漏报出在“没生成”还是“被验证误杀”。
- 离线门禁：`cmd/evalgate`，脚本 `scripts/eval-gate.sh`。默认阈值：确认召回、候选召回、精确率各最多下降 0.02；单类别（≥5 个用例）召回最多下降 0.05；新增已确认负例 0 个；待复核率最多上升 0.05。数据集指纹不同则拒绝比较。退出码：0 通过、1 回归、2 输入错误。
- 可复现：`AICR_LLM_REPLAY_MODE=record|replay|record_missing` 与 `AICR_LLM_REPLAY_DIR` 录制/回放 LLM 响应，回放模式下不产生任何实时调用。

## 2. 降低误报

| 编号 | 改动 | 关键位置 |
|---|---|---|
| 2.1 | `not_required` 通道不再直接放行：依赖可达性（reachable/imported/unreachable/dev_only/unknown），不可达与仅开发依赖降为 informational；未验证密钥转 LLM 分诊，公钥直接否决；Trivy 配置项按规则聚合 | `dependency_reachability.go`、`tool_triage.go` |
| 2.2 | 项目防御画像：全局过滤器、模板自动转义、被禁用的防护、MyBatis `${}` 等事实带源码位置注入 Analyzer/Confirmer 提示词；自动转义模板中的普通插值 XSS 确定性否决（URL/事件/样式/脚本上下文除外） | `defense_profile.go`（scan 与 ai 两处） |
| 2.3 | 确定性链路证明：主机侧按模型给出的链路重新推导变量传播，链路断裂的“已确认”降为待复核，并记录断点 | `chain_proof.go` |
| 2.4 | 高危复核：Critical/High 确认后做对抗反驳（反驳必须引用真实源码节点）；可选第二模型独立盲审，意见不一致转待复核 | `ai/high_impact_review.go` |
| 2.5 | 结论分级 `confidence_tier`：confirmed（确定性证明/工具/人工）、likely（仅模型）、needs_review、rejected、informational；列表默认显示“可报告”层级，SARIF 与报告同步输出 | `confidence_tier.go`、`finding_query_scope.go` |
| 2.6 | 从误报反馈学习防御：标记误报时选择原因（有效净化函数、全局过滤器、非生产路径、不可达），生成待审批的项目防御条目；审批后对后续扫描生效，并使该项目自动判定缓存失效 | `security_model_feedback.go`、`handlers/security_model_handler.go`，前端“防御学习”页签 |

相关接口：`POST /findings/:id/false-positive-feedback`；`GET/POST /projects/:id/security-models`；`POST /projects/:id/security-models/:entry_id/review`；`DELETE /projects/:id/security-models/:entry_id`。发现列表支持 `confidence_tier` 查询参数。

## 3. 提高检出率

| 编号 | 改动 | 关键位置 |
|---|---|---|
| 3.1 | 入口切片：枚举 HTTP/MQ/定时任务入口（Spring、Laravel、JAX-RS、Servlet、Express、NestJS、Next.js、Flask/FastAPI、Celery、Go HTTP），每个入口连同其被调函数打包成一个审计单元，行号保留 `Line 文件:行 |` 格式 | `entry_slices.go` |
| 3.2 | 入口覆盖率检查点 `entry_coverage`；因字节预算或阶段超时未覆盖的文件，自动创建增量续扫任务（深度上限 3） | `coverage_continuation.go` |
| 3.3 | Analyzer 前确定性证据预取：所在函数、调用方、全局鉴权配置、Mapper SQL、全局防御引用 | `evidence_prefetch.go` |
| 3.4 | 专项视角补扫：命中 sink 模型的单元，以及接收对象 ID 并访问数据的入口切片，按漏洞族（查询注入、命令/代码执行、文件访问、出站请求、输出注入、不可信解析、访问控制）分别审计，采用正向追踪、逆向回溯、绕过视角多次采样后取并集；新候选打 `perspective:<族>`、`perspective_only` 标签。主扫描的专项提示也改为基于 sink 匹配结果，不再按关键词猜测 | `ai/scanner_perspectives.go`、`perspective_plan.go` |
| 3.5 | Source/Sink/Sanitizer/Defense 模型数据化（YAML，RE2），可用仓库内 `.aicr/security-models.yaml` 与已审批的项目条目覆盖 | `security_models.go`、`security_models/default.yaml` |
| 3.6 | 可选 Joern 跨过程污点流：作为候选来源，与 Semgrep 同等对待，必须经过 LLM 验证；路径以 Source/Propagation/Sink 格式写入数据流 | `sandbox/joern.go`、`sandbox/joern_taint_flows.sc` |

## 4. 配置开关

环境变量（已写入 `.env.example` 与 `deploy/linux/.env.example`）：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AI_AGENT_ADVERSARIAL_REVIEW` | `true` | 高危确认后的对抗反驳 |
| `AI_AGENT_SECOND_OPINION_PROVIDER/MODEL/BASE_URL/API_KEY` | 空 | 第二模型盲审；更换服务商或地址时不会复用原密钥 |
| `AI_AGENT_ENTRY_SLICE_BUDGET_MB` | `8` | 入口切片总预算，0 表示不打包切片 |
| `AI_AGENT_PERSPECTIVE_SAMPLES` | `2` | 每个单元每个漏洞族的采样次数，0 关闭 |
| `AI_AGENT_PERSPECTIVE_TEMPERATURE` | `0.4` | 采样温度；`stability` 执行模式下固定为 0 |
| `AI_AGENT_PERSPECTIVE_MAX_REQUESTS` | `200` | 专项视角请求上限，超出时优先保证每个单元的第一次采样 |
| `AICR_JOERN_ENABLED` | `false` | 全量扫描运行 Joern（增量扫描从不运行） |
| `AICR_JOERN_HEAP` / `AICR_JOERN_TIMEOUT_SECONDS` / `AICR_JOERN_MAX_FLOWS` | `2g` / `1200` / `200` | Joern 堆大小、超时、每类流数上限 |

任务配置（`ScanTask.Config` JSON）可逐任务覆盖：`entry_slices`、`auto_continue_uncovered`、`perspective_passes`、`joern`。

Joern 需要以 `--build-arg INSTALL_JOERN=true` 构建沙箱镜像（打包脚本读取 `INSTALL_JOERN` 环境变量；开启 `AICR_JOERN_ENABLED` 后，后台重建镜像会自动带上该参数）。沙箱容器内存需大于 Joern 堆大小加约 1G。

## 5. 其他

- 删除未被引用的 `PipelineOrchestrator`（`scan/pipeline.go`）及只被它使用的 `SinkFinderAgent`、`ChainAnalyzerAgent`、`PlanAgent`、`BrainContext`。
- 精确判定缓存契约升级为 `aicr-exact-verdict-v24-defense-profile-chain-proof-high-impact`，旧缓存不会沿用。
- 每项功能有对应的 `*_1013_test.go` 测试；`go vet ./...`、`go test ./...`、前端 `tsc` 与生产构建均通过。

## 6. 已知限制

- Joern 脚本未在真实 Joern 上运行过（本次环境无法下载 Joern）。Go 侧的命令构造与输出解析有单元测试。首次启用请先在小仓库上试跑，并查看任务事件中的 Joern 日志。
- 方案中的 3.7（高危可执行验证）本次未实现。`confidence_tier` 已预留读取 `executable_validation` 证据的位置，目前只有链路证明、工具证据和人工复核能把发现提升为 confirmed。
- 专项视角补扫会增加 LLM 调用。建议先用门禁在标注集上比较开启前后的候选召回与待复核率，再决定 `AI_AGENT_PERSPECTIVE_SAMPLES` 与请求上限。
