# 1022 09:36 批次：检索、补证和网关恢复修复

实施日期：2026-10-23；a/c/d 补充修复：2026-10-24。日志来源：`scan-tasks-since-1022-0936.tar.gz`。本次在已有 1021 修复的工作区上继续修改，保留原有未提交工作。

## 历史基线与读取方式

压缩包包含大小写不同的 `CRMEB-1022-09h36`（PHP，任务 `87d859bc`）和 `crmeb-1022-09h36`（Java，任务 `542a8a8a`）。Windows 的普通解压会合并这两个目录；现有 `CRMEB` 目录里的 task_summary 实际属于 Java 任务。此次从原压缩包单独读取 PHP 项目，按任务 ID 核对六个任务，避免漏算。

| 任务 | ID 前八位 | 未完成业务链单元 | 未完成候选补证 |
| --- | --- | ---: | ---: |
| java | d7c62a5a | 4 | 8 |
| idurar | 3bb6bc14 | 38 | 11 |
| monica | 129aff83 | 264 | 25 |
| jshERP | 01edd2f0 | 225 | 145 |
| crmeb Java | 542a8a8a | 277 | 101 |
| CRMEB PHP | 87d859bc | 534 | 318 |
| 合计 | | 1,342 | 608 |

这些是 task_summary 的历史告警计数，两个列的对象不同，不能相加作为独立漏洞数量。“未知检查”是业务链内部维度的数量，也不是额外失败任务。机器可读基线见 [SCAN_1022_WARNING_BASELINE.json](SCAN_1022_WARNING_BASELINE.json)。

## 1. 检索目录命中后继续读取原文

`search_files`、`search_declarations`、`search_schema` 原来只返回 `actual_targets`。业务链或候选补证随后再次调用模型，模型可能重复目录查询、遗漏原文读取，最终出现 `no_new_chain_source`、`chain_source_partial` 或未闭合计划。

新增 `evidence_discovery.go`，供业务链和候选补证共用：

- 在再次调用模型前，自动按宿主返回的准确路径、起止行执行一次源码读取。
- 每次最多追加 24 个目标；溢出的目标和未完成分页保留为 continuation。
- `alternative_targets` 只用于导航，不自动替换原始请求。
- 目录查询的 partial、读取失败、外部缺口继续保留，文件名命中不成为安全结论。

Java CRMEB 的 67 个未闭合业务链中，58 个已经给出了六个维度的回答，却仍因源文件检索没有闭合而失败。这类记录说明源码读取与模型回答之间存在执行断点；不能据此预测修复后一定闭合多少任务。

## 2. 修复检索范围和缺失诊断

- CommonJS 的 `exports.SendInvoice = ...`、`module.exports.SendInvoice = ...` 现在可被声明查询发现；排除注释、字符串和正则中的伪声明。对应 idurar 的 `SendEmailTemplate.js` 场景。
- 查询文件名无命中时，提供所查目录内实际存在的文件作为备选，帮助定位采用其他名字的路由或配置。
- 扫描中不存在所查源码目录时，明确标记 `source_not_in_scan`。
- 重复读取 `update/read` 等同名声明时，阻止自动引入其他处理器、翻译文件等无关源码；明确的 callers 请求仍可执行。
- callers 无命中、名称过于模糊分别标记为 `not_found`、`ambiguous`，不再报告为完整检索。
- 源码 IO 错误统一使用错误代码在前的格式，正确归为 `failed` / `retry_retrieval`。

## 3. 业务链增量补证可继续推进

- `unknown` 是未解决的问题，收到通过源码契约校验的新答案时允许更新；原来这被当成两个结论互相冲突而丢弃。
- 如果新答案变为 unknown，则重新打开该检查；两个明确结论冲突时仍要求重新评估。
- 两个维度一起修复没有进展时，在已有有效结构化检查的前提下，允许收窄为单维度修复一次，受原调用预算约束。

没有提高模型调用、token 或补证轮次上限，也没有将 unknown 自动改成安全。

## 4. 源码引用修复和结论状态一致

1022 的 JSP、路由和模板候选多次因源码引用不精确而停在字段修复。虽然已有 evidence_id 支持，通用输出 schema 和部分复核提示仍要求同时填写路径、行号和原文。

本次统一为两种可选编码：优先 `evidence_id + evidence_offset`，无 ID 时使用准确路径、原始行号和原文。对已经提供源码的修复，附上宿主坐标提示，帮助模型选择正确的 ID/偏移。

提示不会改写模型结论、代选证明角色或补造原文。无效 ID、冲突坐标、截断源码和没有独立证明节点的回答仍不能通过校验。

另修复一类诊断错误：高风险候选的 rejected 回答虽然通过了输出字段校验，但没有足够反证，原流程仍将它记录为 `incomplete_verification_fields`，同时 validation_errors 为空。现在把该回答恢复为 needs_review，按剩余检索目标或真实外部事实继续处理，避免错误归因或接受没有依据的安全结论。

## 5. SSE / HTTP 200 业务错误分类与重试

后端日志共有 16 次 `LLM SSE 返回业务错误`，Analyzer 7 次、业务链 5 次、Confirmer 4 次，全部仅记录 attempt=1。解析器原来把业务错误压成普通文本，重试逻辑无法识别。

新增结构化错误类型，供 SSE 和 HTTP 200 JSON 共用：

- 未知业务错误进入有界瞬时重试。
- 网关、限流、超时采用对应的现有恢复路径。
- 明确的鉴权、额度、上下文超限分别保留终止或缩减输入的处理。
- 对外只输出固定错误类别及数值状态码；上游 message/code/type 原文不写入日志。
- 失败 SSE 流中已经收到的部分正文不作为成功结果使用。

旧日志已丢弃上游错误载荷，因此无法从这批记录还原网关的具体远端故障。

## 6. a：停止原因与具体缺口分开统计

保留每个未完成业务链单元一个主停止原因，改用固定优先级，消除 gaps 顺序对结果的影响。新增 `detail_reason_counts`，对终止 gaps 和最后一次宿主检索中的缺口按任务去重，显示 `outside_scan_selection`、`source_not_in_scan`、`local_lookup_unresolved`、`unsupported_request`、`inventory_not_found`、分页与读取失败等细因。

主原因互斥，细因可重叠；metadata 和告警文字明确注明两种计数口径。“未知检查”仍按检查维度计数，不能加进失败任务数。历史已解决的早期检索缺口不作为当前细因。

新增离线脚本及报告，直接从原始压缩包读取，不调用模型、不解压大小写冲突目录：

```powershell
python scripts/summarize_business_chain_gaps.py scan-tasks-since-1022-0936.tar.gz --output docs/postmortems/SCAN_1022_CHAIN_GAP_BREAKDOWN.json
```

原始记录中，PHP 的 348 个 `no_new_chain_source` 单元包含 114 个声明/配置未定位、111 个清单查询未命中、8 个扫描范围外请求；Java 的 149 个此类单元包含 20 个声明/配置未定位、62 个清单未命中、13 个扫描范围外请求、1 个宿主核验缺源码。这些细因有重叠，也不是漏洞数量。详见 [完整离线分类](SCAN_1022_CHAIN_GAP_BREAKDOWN.json)。

## 7. c：业务链缺源码终态与恢复

链级新增 `chain_source_not_in_scan` 停止标记，映射到 `Failure.Kind=source_not_in_scan`、`Retryable=false`、`NextAction=provide_missing_source`。只有所有剩余请求都有宿主核验的缺源码结果，且没有混合检索失败、未读分页或不完整源码时才能进入。

此终态仍是 `incomplete`，保留 unknown 检查，不成为 completed 或安全结论。相同源码和策略下恢复经过核验的终态时直接返回；提供新源码后，由源码指纹和策略匹配决定重新审计，避免重复消耗模型调用。

## 8. d：ThinkPHP 证据关联

- 从真实 ThinkPHP Route facade 导入/全限定名称识别 `Controller/action` 和 `a.b.Controller/action`。按同一应用目录、实际 namespace 和方法解析，拒绝跨应用同名类、歧义和动态目标。非默认控制器层级、后缀或 namespace 配置保留未解析缺口。
- 绑定路由自身和词法上包围它的 group，保留前缀、后置 middleware/options 的原始区间；中间件实现只来自显式类引用，不把同文件其他路由的鉴权施加到当前路由。
- 新增 `thinkphp_route` 请求类型；`global_auth_config` 可取得当前项目及应用的 middleware、route、app 配置和实际中间件实现。配置注册只是源码证据，启用范围和拒绝分支仍须验证。
- `mapper_query` / `persistence_mapping` 沿实际 DAO 继承、`setModel()` 类常量、Model/Query 和已上传框架源码检索执行与绑定。缺框架实现、声明歧义、解析或窗口未完成时保持缺口。动态调用关系需要模型依据原文验证，不能仅凭 API 名称认定安全或注入。
- PHP SQL 契约区分 `raw` 表达式构造与真正执行调用；不再把单独的 `Db::raw(...)` 当成已执行 SQL。已有确认/驳回证据要求保持有效。

## 策略标识与验证

新扫描快照和恢复轨迹可通过以下标识识别此次实现：

- `business-chain-v12-source-gap-diagnostics`
- `evidence-recovery-v17-discovery-source-repair`
- `structured-discovery-thinkphp-20261024`
- `java-php-evidence-v3-thinkphp-bindings`
- `compatible-sse-json-classified-errors-v2`

业务链策略升级会阻止旧策略的完成检查点被当成新策略结果直接复用；提示词文件变更也会更新 prompt fingerprint。

已通过完整后端 `go test ./... -count=1`，并执行了新增及相关定向回归。测试覆盖 discovery 到原文读取、分页和失败保留、未知检查合并、收窄修复、源码 ID 与伪造引用、未证明的驳回、CommonJS 声明、同名函数隔离、SSE 重试与终止边界。使用本地伪模型和测试 HTTP 服务，没有调用真实模型网关。

2026-10-24 补充修复后再次通过完整后端测试（AI 包 8.969s，scan 包 37.775s），离线统计脚本单元测试通过，`git diff --check` 通过。新增回归覆盖主原因稳定性、细因去重、真实检索器附带上下文的缺源码终态、混合缺口与伪终态拒绝、检查点恢复、新源码指纹重新审计、ThinkPHP 路由/分组/中间件作用范围、配置隔离、DAO/Model/Query/执行绑定原文检索，以及 raw 构造器不能单独确认 SQL 注入。

## 部署后验收

此次修改未部署，也未启动在线扫描。上线后先核对任务快照中的上述版本，再用相同源码、配置和模型重跑未完成阶段；旧业务链策略需要重新审计，不能仅清空 error_msg。比较每类未完成单元、检索轨迹和真实模型调用数量。

未上传源码、跨仓库实现、部署配置、未定义的业务规则以及模型持续给出无效结论仍可能保留为 needs_review。本次离线测试不能证明 1,342 个业务链和 608 个候选会全部闭合，也不能推出新扫描的误报率或在线耗时。
