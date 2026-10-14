# 1014-1009 导出分析：失控修复的效果与剩余校验问题

分析日期：2026-10-14。导出包：`scan-tasks-since-1014-1009`，包含 idurar `88921150`（4h42m）和 java `2c04672a`（1h31m），两者均为 completed_with_warnings。
快照为 `sec-completion-recovery-v7-timeout-ceiling-resample-no-thinking`，请求超时 900 秒，上下文 390K，说明 PR #8 已部署。日志中还有 11:28 被取消的 monica 补跑 `ce774401`，下文“全部任务”的统计包含它。

## 与上一轮（1013-2114）对比

| 项目 | idurar 上一轮 | idurar 本轮 | java 上一轮 | java 本轮 |
| --- | ---: | ---: | ---: | ---: |
| 业务链未完成 | 21 | 12 | 1 | 0 |
| 其中模型输出截断 | 11 | 1 | 0 | 0 |
| 分析/确认阶段未完成 | 1 | 0 | 3 | 0 |
| 补证未完成的候选 | 16 | 6 | 3 | 2 |

全部任务中，失控后的采样修复（`event=runaway_resample`）共 84 次：
- 81 次给出了结论，用到的 token 中位数 11.5K，最多 39.9K；
- 1 次再次失控，随后关闭思考的兜底以 824 token 给出结论（`outcome=answered`），说明 `agent` 路由支持关闭思考；
- 1 次在 64K 预算下超时，见问题 1；
- 1 次因任务被取消而中断。

`reason=answer_started`（答案已开始写，续到上限）共 6 次，其中 4 次给出结论。

## 问题 1：64K 预算在网关负载下超时

本轮网关明显变慢：每 token 中位耗时 7–10 毫秒，上一轮约 5 毫秒。idurar 的分析候选 `setup.js` 在采样修复时用 64K 预算，900 秒内只生成了约 5.1 万 token（20.5 万字符推理，约 17.6 毫秒/token），随后超时。请求以错误结束，关闭思考的兜底没有机会执行，白白占用 15 分钟。

修复（`ai/completion_recovery.go`）：
- 推算输出上限时，最慢速度按 18 毫秒/token 计：900 秒为 48K，600 秒为 32K。本轮所有给出结论的采样修复都在 40K 以内，48K 足够。
- 超过 32K 的请求若在请求超时内没有完成，按“在上限处失控”处理：该单元的兜底照常执行；之后该路由的上限回到 32K，日志为 `event=ceiling_timeout`。
- 策略版本改为 `sec-completion-recovery-v8-loaded-rate-ceiling-timeout-fallback`，设置页提示同步更新。

## 问题 2：逐字引用的注释行使判定作废

错误信息中两个“模型未补齐验证字段（独立源码引用与证明/反证节点）”的过程相同：
- idurar `actions.js:20`（token 明文存于 localStorage）：确认模型给出了有源码依据的确认，并引用 `authUser.js:34` 的 `//     httpOnly: true,`，用来说明 httpOnly Cookie 的分支已被整体注释禁用。
- java `WebSecurityConfig.java:44`（硬编码凭据）：高危复核以“示例项目”为由驳回，并引用第 30 行的类注释。

两处引文都与原文逐字一致，但注释行没有可执行代码，确认合同把它当作“未引用原始语句”，整条判定因此作废。

修复（`ai/blind_confirmation.go`）：
- 逐字一致的注释节点不计为证据，也不报错，持久化时也不保留；
- 不一致的引文仍按编造报错；
- 判定仍需至少一个与源码对上的可执行节点。

策略版本改为 `blind-source-contract-v3-exact-lines-comment-context`。

高危对抗复核的反证节点保持原规则：注释节点仍会使反驳作废，这是更保守的一边。

## 问题 3：CWE-916 在盲审中失去“算法类”分类

java `MD5.java:34`（口令哈希强度不足，CWE-916）：
- 分析阶段按分类“弱加密/密码学风险”识别为算法类，不要求证明外部可控性；
- 确认阶段的盲审只保留 CWE 名称，而 CWE-916 没有名称映射，也不在算法类列表中，于是被要求证明外部可控性。

修复（`ai/agent_finding_identity.go`）：CWE-916 加入算法类，补充名称“口令哈希计算强度不足”，关键词增加“口令哈希/密码哈希/password hash”。

## 问题 4：修复代码生成的单个发现限时 5 分钟

`scan/finding_remediation.go` 对每个发现固定限时 5 分钟，这是按原来 150 秒请求超时设定的。本轮 idurar 有两个修复在最后一次请求进行 93 秒和 100 秒时被截断。现在改为“请求超时 + 5 分钟”：900 秒对应 20 分钟。

## 问题 5：检索只能找声明，回答不了“谁在用它”

idurar 有 4 处补证或业务链停在“没有新增源码”，问的都是某个声明在哪里被使用：
- `increaseBySettingKey callers / caller argument binding`；
- `OrderForm 的调用方（渲染该表单并提交到后端订单接口的模块）`；
- `LocalSingleStorage` 被反复请求，请求的文件里都没有它；
- `helpers.image()` 的实际调用点。

检索器只能按路径和符号名定位声明，每一轮都只能返回已经提供过的声明文件。

修复（`scan/repository_symbol_references.go`）：
- 请求的符号描述中出现 callers、usages、mounted、调用方、调用点、引用位置、挂载等字样时，取出其中的标识符，在全部扫描源码中逐字检索它在声明文件之外的引用，返回每处引用前后各 12 行的源码；纯注释行不计。
- 一次检索没有任何新源码时，对请求中声明过的标识符做同样的检索。
- 找到引用时，反馈列出引用位置；找不到时明确告知“除声明文件外，没有任何文件引用 X”，并说明动态调用、字符串拼接或框架反射引用无法排除。
- 出现超过 40 处的名称（如 `request`）视为过于通用，不逐一提供，只提示模型指明具体调用。

## 问题 6：前端 `@/` 别名导入无法解析

JS 导入解析此前只支持相对路径和 package.json 的 `_moduleAliases`（idurar 后端用的就是这种）。idurar 前端的导入全部写成 `@/...`，别名声明在 `vite.config.js` 和 `jsconfig.json` 中，因此导入图里没有任何前端之间的连接。`redux/adavancedCrud/actions.js` 对 `request` 的调用由此一直无法解析。

修复（`scan/repository_evidence_javascript.go`）：在最近的 package 目录中读取已声明的别名：
- jsconfig/tsconfig 中的 `compilerOptions.paths`（含 `baseUrl`）；
- Vite 的 `resolve.alias` 中写成 `path.resolve(__dirname, dir)` 或 `fileURLToPath(new URL(dir, import.meta.url))` 的条目。

不按文件名推测；`@ant-design/icons` 这类作用域包不会被 `@` 别名误解析。

## 问题 7：缺失文件只说“可能不存在或被排除”

idurar 上传的 367 个文件全部扫描，`quoteController`、`paymentModeController` 并不在上传内容中，但反馈仍写“可能不存在或被排除”，3 条业务链因此反复请求。

修复：对扫描范围外的路径检查上传目录，并据实说明：
- 磁盘上不存在：明确告知上传源码中不存在该文件；
- 存在但被扫描筛选排除：明确告知被排除；
- 无法检查时保持原文。

## 问题 8：两类发现被套用了不适用的合同

- `forgetPassword.js:46`（CWE-330，shortid 生成重置令牌）来自业务逻辑扫描器，最终证据门禁要求业务入口/对象/敏感操作链。门禁本来已经排除 CWE-338，现在一并排除同类的 CWE-330 与 CWE-331（`scan/scanner_taint_evidence.go`）。
- `setup.js:21`（未导入 Joi，必然抛出 ReferenceError）的 dimension 为 bug，确认阶段却按污点漏洞要求证明外部可控性和 source/sink。现在 bug、performance、maintainability、style 维度的发现按算法类处理，盲审保留 dimension 字段（`ai/agent_finding_identity.go`、`ai/blind_confirmation.go`）。

## 问题 9：模板分页耗尽补证额度

`helpers.js` 的候选为了查看 `Invoice.pug` 与 `Payment.pug`，每轮每个文件只能拿到 240 行（4 页 × 60 行），补证额度在翻页中耗尽。本轮提示词 p90 只有 58K token，上下文为 390K，因此每个文件每轮最多返回的页数改为 8 页（480 行），见 `scan/repository_evidence_pages.go`。

检索策略版本改为 `...-symbol-references-declared-aliases-upload-state-20261014`。

## 仍未修改

- **业务链未知检查（44 项）：** 大部分是租户隔离、幂等、事务等检查。idurar 本身没有租户字段，模型因为看不到对应的模型定义而保留为未知。问题 5–7 能补上一部分源码；其余属于审计结论的取舍，不宜由主机代为判定。
- **业务链轮次上限（3 个）、契约未通过（2 个）、截断（1 个）：** 都属于模型输出行为，现有的重试与采样机制已覆盖。
- **`update.js`（CWE-841 状态流转）：** 缺少全局控制与反例检查，属于逻辑漏洞的证据要求，保持不变。
