# 1013-1557 导出分析：专项视角进度与扫描范围外源码

分析日期：2026-10-13。导出包：`scan-tasks-since-1013-1557`（java `867632c7`，completed_with_warnings，用时 1.5 小时）。
快照仍为 `sec-completion-recovery-v3-final-attempt` 与 `decided-candidate-or-supplied-source-v1`，说明 `SCAN_1013_1016_REASONING_BUDGET.md` 中的修改尚未部署。本轮 java 没有业务链未完成告警。

## 问题 1：「1 个候选的自动补证尚未完成：请求的本地证据尚未检索完整=1」

候选为 `csrf/src/main/webapp/index.jsp:13`（状态变更表单缺少 CSRF 令牌）。补证请求 `csrf/src/main/java/.../OrderServlet.java` 与 `CSRFTokenHandler.java`，均返回 `outside_scan_selection`，最后以阻断的 `no_new_evidence` 结束。

本次 186 个扫描文件中，`csrf` 模块只有 `pom.xml`、`index.jsp`、`web.xml`，没有任何 `.java` 文件；其他模块的 `src/main/java` 正常在列。扫描文件筛选没有排除该模块，说明上传内容不含这部分源码。重跑无法取得，因此“检索尚未完成”的提示不准确。

修复：
- `scan/repository_missing_path_feedback.go`：请求文件不在清单中，且其所在的最深已扫描目录下没有任何同类型源码时，额外返回 `source_not_in_scan:<path>`，并告知模型该模块不含此类源码。同类型源码存在的模块里猜测的文件名仍按原来的 `outside_scan_selection` 处理。
- `ai/evidence_recovery.go`：一轮补证中全部请求及全部缺口都属于 `source_not_in_scan` 时，以非阻断的 `source_not_in_scan` 结束，候选保持待复核并记录缺失文件；混有其他本地缺口时仍按 `no_new_evidence` 阻断。
- 该候选的源码覆盖视为不完整：Analyzer 的收紧逻辑不会把它判为“本地未证明”而驳回；最终证据门禁不对其自动判误报，原因写明缺失文件，复核队列分类为 `coverage_required`。只认主机补证轨迹，模型自行写的同名标签无效。
- 不再计入“自动补证尚未完成”告警，改为扫描提示：“N 个候选依赖本次扫描源码中不存在的文件（…）：请补充上传这部分源码后重新扫描”。

## 问题 2：「LLM 源码扫描」扫描中显示 86 个，完成时恢复为 232 个

源码分片 232/232 完成后，专项视角补扫（`scanner_perspectives.go`）以 Scanner 身份上报进度，事件类型同为 `scanner_batch`，文案也是“LLM 源码扫描：已处理 x/64 个源码分片”（idurar 为 86）。前端按最新事件取 Scanner 计数，详情接口也只保留最新一条 `scanner_batch`，于是 232 被 64/86 覆盖；最终 `agent_complete`（`planned_inputs: 232`）到达后才恢复。java 这段补扫持续约 50 分钟。

修复：
- 后端：补扫单元（`perspective/` 前缀）改用 `scanner_perspective` 事件、`llm_perspective_pass` 工具名和“LLM 专项视角补扫：已完成 x/y 个请求”文案；断点续扫仍使用原 `scanner_batch` 检查点。详情接口为补扫和业务链各保留最新一条进度事件。
- 前端：新增“LLM 专项视角补扫”阶段（请求/分钟），也能按 `perspective/` 单元 ID 识别旧版后端的事件，因此源码扫描计数不再被替换；补扫在全部请求返回或 Scanner 完成时结束。

## 补充：idurar `3c39b6e8`（导出时仍在运行，按后端日志分析）

两次上传的导出包内容相同，都不含 idurar 的任务数据（README 注明导出时该任务仍在 analysis）。以下统计来自 `backend_logs_full.txt` 中截至 19:46 的记录。部署版本与 java 相同。

- Analyzer 自 16:00 起运行，19:25 进度为 360/364；业务链审计 19:01 结束，76/115 完成。39 个未完成的原因：轮次上限 22，没有新增源码 8，输出截断 8，契约未通过 1，未知检查 99。旧上限为 6 轮/8 次调用。`SCAN_1013_1016_REASONING_BUDGET.md` 已把上限调为 8/10，但尚未部署。
- 共 1377 次 LLM 请求，377 次（27%）的结果是“LLM 输出预算耗尽，未产生正文”，之后再以 16K/32K 重发。这些请求占 1941 分钟供应商耗时中的 644 分钟（33%）。各请求实际所需 token：
  - Analyzer：69% ≤8K，19% ≤16K，4% ≤32K，6% 超过 32K；
  - 业务链：36% ≤8K，27% ≤16K，29% ≤32K，7% 超过 32K。
- 按本次请求序列回放阶段学习起始预算，32K 以下的浪费：

  | 策略 | idurar 3c39b6e8 | java 867632c7 |
  | --- | ---: | ---: |
  | 已部署（按单元学习） | 581 分钟 | 108 分钟 |
  | 阶段学习，阈值 25% | 367 分钟 | 95 分钟 |
  | 阶段学习，阈值 10% | 154 分钟 | 46 分钟 |

  阈值 25% 时，Analyzer 中需要 16K 以上的回复只占约 10%，起始预算停在 16K，这些请求每个仍要先浪费一次 16K 尝试。

修复：
- `ai/completion_stage_budget.go`：耗尽比例阈值由 25% 改为 10%，最少样本数仍为 8，策略版本改为 `sec-completion-recovery-v5-stage-learned-start-10pct`。上限提高后，提前结束的回复不会多耗 token；真正需要更大预算的回复无论如何都会被重发到那一级，所以起始更高只会省掉被丢弃的尝试。路由拒绝更大预算时仍按原逻辑回退。

未修改：
- 59 个请求（Analyzer 24，业务链 35）在 32K 时仍耗尽，共 196 分钟，属于模型推理失控，与此前结论相同。
- 13 个候选在批内补证受阻后又单独补审了一次，共 42 分钟，其中 12 个得到结论，保留这一路径。
- 业务链的“没有新增源码”和未知检查需要该任务的 checkpoint 才能逐项判断，待补导出后再分析。
