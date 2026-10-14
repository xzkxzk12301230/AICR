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

## 未修改

- 业务链：未知检查 44 项、没有新增源码 6 个、轮次上限 3 个、契约未通过 2 个、截断 1 个。“没有新增源码”中有 3 个是在问“谁调用了 X”：
  - `increaseBySettingKey` 的调用方；
  - `OrderForm` 的调用方；
  - 前端 `@/request` 别名导入。

  idurar 补证 `LocalSingleStorage.js` 也是在问“哪个模块 require 了它”。目前只有 JavaScript 的 import 图在少数情形下提供调用方源码，可考虑加入通用的“符号引用位置”检索。
- idurar 补证另有：请求额度不足 1 个（`helpers.js` 的模板分页），轮次上限 1 个；`forgetPassword.js` 和 `update.js` 两个候选缺少业务链节点或全局控制证据。
