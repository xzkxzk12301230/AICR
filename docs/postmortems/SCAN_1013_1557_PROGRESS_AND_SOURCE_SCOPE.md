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
