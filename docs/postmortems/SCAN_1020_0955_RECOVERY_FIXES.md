# 2026-10-20 09:55 扫描日志后续修复

修复日期：2026-10-21。输入：`scan-tasks-since-1020-0955` 中的任务摘要、检查点、发现和 `backend_logs_full.txt`。本次为源码修复与离线验证，没有部署或重新运行线上扫描。

## 日志基线

按 `job_id` 合并 `business_chain_state` 与 `business_chain_audit`，以检查点更新时间选取最新结果。以下四个任务均已结束，状态为 `completed_with_warnings`；失败原因按 `failure.kind` 分类，契约类包含无效 JSON/检查项。

| 项目 | 业务链总数 | 未完成 | 输出截断 | 调用/token 预算 | 输出/源码契约 | 检索停滞 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| java | 37 | 3 | 3 | 0 | 0 | 0 |
| idurar | 115 | 47 | 22 | 15 | 9 | 1 |
| jshERP | 750 | 512 | 416 | 55 | 36 | 5 |
| monica | 912 | 553 | 355 | 128 | 63 | 7 |

上述检查点使用 `business-chain-v8-incremental-checkpoint-evidence-ids`，候选补证使用 v14，确认上一轮代码已经运行。整个后端日志有 16,457 条业务链 SSE 汇总记录，其中 5,862 条为 `finish_reason=length`，这些记录的 `completion_tokens` 全部是 8192；4,981 条截断记录正文为空。这是请求记录数，包含重试，不能等同于独立审计任务数。

导出时 `CRMEB-1020-10h19` 中的实际任务 ID 为 `1122edf6-e2f2-4dd3-8af6-150c82bc488f`，仍在运行；594 个已有状态中含 9 个尚无最终失败分类的在途任务。EspoCRM 仍为 pending。这两个快照不能作为扫描完成后的失败率或“无漏洞”结论。导出清单列有 7 个任务，本地只有 6 个任务目录；另一个 CRMEB 任务没有独立可分析的检查点目录，不重复计算大小写冲突的目录。

## 1. 恢复业务链的模型输出恢复流程

v8 的 `chatBusinessChainObserved` 直接调用传输重试，绕过已有的 completion recovery。空正文截断后虽然将六个维度拆为两个、一个，但后续请求仍只有 8192 token；推理与最终 JSON 共用这个额度，拆分检查项不能保证产生正文。

实例：java 任务的 `8617fce150450b3d8754e9bdbc890ed511699ecb2a18da7a2d4b4fe51672f4a5` 在 10:07:47、10:13:44、10:15:27、10:16:46 均出现输出 8192 token、正文为空的截断。

现在业务链接回原有的自适应输出额度、阶段学习、重新采样及受支持路由的关闭思考回退；仍无法恢复时继续按维度拆分。增加预算包装器的解包，使恢复流程能看到真实模型身份、种子和请求超时，不会将不同模型的额度学习混为一谈。

每次底层尝试仍先持久化预算；计费保守预留改为“估算输入 + **本次有效输出上限**”，包含恢复时提高的额度。12 轮、14 次逻辑请求、42 次底层尝试、512,000 token 保守预留上限保持不变。关闭思考回退不会再把预算耗尽或检查点写失败伪装成输出截断。

涉及：`ai/business_chain_state.go`、`ai/completion_recovery.go`。

## 2. 增量修复保留具体校验错误

旧逻辑先丢弃无效检查项，再校验合并结果，具体的错误 ID、错误原行号或源码引用会退化为 `checks: missing ...`。模型不知道需要改正哪一处，容易反复失败或耗尽请求预算。

现在修复提示保留原回复的具体校验错误，缺失维度仍以已经合并通过的检查集合计算。ID 错误明确要求使用当前包中的 ID、零基偏移，并避免猜测重复坐标。坏 ID、越界偏移和不一致引用仍然不通过校验；没有放宽漏洞确认条件。

涉及：`ai/business_chain_audit.go`、`ai/business_chain_contract.go`。

## 3. 精确源码请求不再被同名 Service 替代

jshERP 的审计任务 `3fab3d884a109c63a2f0fa4b567baf5df30c3e09040678bbf64f47e4a3d4a2a0` 请求 `DepotController.java` 中的 `updateDepot`，检索器却将路径改成唯一同名声明所在的 `DepotService.java`。模型仍缺 Controller 的权限/调用上下文，重复补证。

现在已存在文件的 `source` 请求保留文件边界：声明名不对时提供真实声明清单和文件上下文，明确标记该声明未找到。命名的 `service_callee` 请求仍可导航到真实唯一实现。另修复了文本配置检索将 Java/PHP 中的调用点或注释中的方法名当成目标已找到的问题。

涉及：`scan/repository_lookup_correction.go`、`scan/repository_typed_lookup.go`。

## 4. 检索状态按原请求追踪

idurar 的 `adminController/index.js` 曾因为另一请求的 `adminController/read.js` 不存在而被标成 `not_found`：旧实现用 symbol 子串匹配整批缺口。路径纠正后的源码又会因不匹配原路径而被标成 `unresolved`。

现在保留原始请求身份，贯穿符号列表展开、路径纠正、请求排序、分页和共享去重；每个请求只获得自己处理过程中产生的缺口，以及其实际目标区间内的已发送源码和续读目标。窗口不足只影响对应请求。已发送、历史已发送、未找到、歧义、取消和部分完成保持分开。

涉及：`scan/repository_evidence_lookup.go`、`scan/repository_lookup_status.go`、`scan/repository_lookup_trace.go`。

## 5. 精确续读不再重新扩展整条链

Monica 候选 `45eb4e3f-486d-4bb0-843e-a5be4a9707fb` 的补证请求从第 4 轮的 24 个增加到第 6 轮的 55 个；jshERP 候选 `ed40a5b2-ebb5-4f63-8a91-9eef29143f63` 增加到 61 个。Vue 页面续读仍触发 Inertia 后端和路由扩展，加上窗口不足时重放整批原请求，产生重复检索。

现在带 `end_line` 的精确源码区间只读取请求范围，不重新展开 Inertia 页面生产者。候选补证优先采用宿主提供的精确续读目标；有逐请求状态时，只对尚未枚举完目标的宽范围查询保留原查询。旧版/自定义检索器缺少逐请求状态时保留保守回退，避免丢失待检索内容。

涉及：`scan/repository_evidence_lookup.go`、`ai/evidence_continuations.go`、`ai/evidence_recovery.go`。

## 策略与验证

- 业务链：`business-chain-v9-completion-recovery-scoped-lookup`。旧 v8 业务链检查点不作为 v9 已完成结果复用。
- 候选补证：`evidence-recovery-v15-scoped-continuations`。
- 检索：`request-provenance-exact-source-scoped-continuations-20261021`。
- 新增 12 个回归测试，位于 `ai/scan_1020_recovery_regression_test.go` 和 `scan/scan_1020_lookup_regression_test.go`。包含真实 HTTP 适配器的本地模拟、恢复预算持久化、硬预算阻止发送、错误诊断、路径/状态隔离、历史证据、符号展开和 Vue 精确续读。
- Go 1.25.0：`go test ./... -count=1` 全后端通过。最后的检索策略标识更新后，上述 12 个测试再次通过（AI 包 0.689 秒，scan 包 2.347 秒）。测试临时目录位于工作区，模型和数据库使用本地测试设施。

这些测试证明对应的程序缺陷已覆盖，不能证明真实模型重扫后的 1,115 个未完成业务链会全部闭合。外部依赖/部署事实缺失、模型继续输出无效结论、真正的预算耗尽仍保留未完成或待复核。下一次重新构建并扫描后，应核对策略标识、空正文截断比例、各失败分类、候选补证请求数量及实际耗时；不能通过隐藏未完成项来降低报错数。
