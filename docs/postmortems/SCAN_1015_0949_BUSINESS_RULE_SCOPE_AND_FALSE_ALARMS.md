# 1015-0949 导出分析：业务规则缺口被用于越权判断，以及四个主机侧误报

分析日期：2026-10-16。导出包：`scan-tasks-since-1015-0949`，包含 idurar `5ea57916`（7h57m）和 java `455ac3ea`（1h32m）。快照中的检索策略以 `...-class-in-file-call-sites-20261015` 结尾，说明 PR #12 已部署。

## 上一轮修复的效果

| 项目 | idurar 1014-1626 | idurar 1015-0949 | java 1014-1626 | java 1015-0949 |
| --- | ---: | ---: | ---: | ---: |
| 业务链未完成 | 18 | 4 | 1 | 0 |
| 其中达到轮次上限 | 9 | 0 | 0 | 0 |
| `tenant_isolation` 未知 | 11 | 0 | 0 | 0 |
| 业务链调用总数 | 556 | 542 | 50 | 44 |

- 租户作用域事实、12 轮上限、`WebSecurityConfig` 类头修复都已生效；java 的 37 条业务链全部完成。
- 补证结束原因中，`external_evidence_required`（不阻塞）有 22 个，其中多数是 `business_rule` 缺口。
- 失控修复：采样修复 93 次，关闭思考的兜底 5 次全部给出结论。
- 网关 502/503/504/EOF 共 98 次重试，idurar 和 java 没有请求最终失败。

## 耗时变长的原因：共享并发，不是逻辑回退

idurar 从 5h21m 变为 7h57m，增量几乎全部在业务链阶段（196 → 330 分钟），但业务链调用数反而下降（556 → 542）。

原因是排队：同时运行的还有 jshERP（本日志中 5392 次调用，导出时已运行约 24 小时）和 monica（4044 次），四个任务共享全局 12 个并发槽位。

| 中位排队时间 | 1014-1626 | 1015-0949 |
| --- | ---: | ---: |
| idurar 业务链 | 3.7s | 82s |
| idurar 确认 | 52s | 95s |
| java 业务链 | 26s | 129s |

公平调度工作正常：idurar 与 jshERP 同时运行时各占约一半槽位时间，网关利用率约 80–85%。如需缩短，可在网关允许时提高 `AI_AGENT_GLOBAL_CONCURRENCY`，或错开超大项目的扫描时间。

## 问题 1：`business_rule` 被用于越权判断（回退）

上一轮为“源码无法定义的业务规则”（例如发票允许哪些状态迁移）新增了 `business_rule:` 缺口。本轮模型把它用于对象级越权：

| idurar CWE-639 | 1014-1626 | 1015-0949 |
| --- | ---: | ---: |
| 驳回 | 20 | 5 |
| 待人工复核 | 0 | 12 |

这 12 条全部是同一个问题：“同一公司内的管理员之间是否要按 `createdBy` 隔离”。上一轮它们被驳回，理由是“单组织 ERP，`createdBy` 只是审计字段”，与业务逻辑提示词中的规则一致：不要为单所有者 ERP 虚构所有者隔离，要指出真正被禁止的主体。

修复：
- `business_rule` 只适用于非授权类的业务逻辑候选。谁可以操作哪个对象，由源码自身的角色和归属模型决定（`ai/agent_verification_decisions.go`，复用 `confirmationCategory`）。
- 扫描侧同样排除授权类（`class:authorization`、`class:object_authorization`、`class:function_authorization`、`class:role_escalation`），并使用候选的真实分类键（`scan/scanner_evidence_contract.go`）。
- 提示词写明 `business_rule` 不用于授权或归属问题，应按源码的角色和归属模型判断（`ai/prompts/business_logic_verification.md`）。

工作流类（CWE-841）仍可使用：发票状态迁移、已取消发票能否收款等，确实需要业务方确认。

## 问题 2：模板中把 CSS 当成调用

`helpers.js:24`（CWE-22）仍在第 5 轮达到上限。模型在 `Quote.pug`、`Payment.pug` 中请求 `image`。上一轮新增的“模板中是否出现该名称”检查命中了 CSS `background-image`，于是返回整份模板，第 1-202 行全是样式，真正的 `helpers.image(...)` 调用在后面。

修复（`scan/repository_symbol_references.go`）：
- 模板中请求的名称如果是另一个文件中声明的函数，按调用形式 `image(` 检索；有调用时只返回调用处前后的源码窗口，没有调用时明确说明。
- 连字符连接的单词（`background-image`、`data-image`）不再视为标识符引用，全仓库引用检索也不会再被 CSS 和 HTML 属性干扰。

## 问题 3：react-email 预览填充被当作提示词注入

`emailVerfication.js` 被正确驳回后，又被“驳回完整性检查”重新打开，原因是第 14 行有隐藏字符。那是 react-email 的标准预览填充：隐藏的 `__react-email-preview` div 中重复 `U+00A0 U+200C U+200B U+200D U+200E U+200F U+FEFF`，用于阻止邮件客户端在收件箱预览中显示正文。

真正的隐藏字符攻击要么使用双向控制符（Trojan Source），要么把零宽字符插在字母旁边伪装标识符。修复（`ai/source_safety.go`）：双向控制符仍然一律标记；零宽字符只有紧邻字母、数字、`_`、`$` 时才标记。策略版本 `untrusted-source-v2-padding-not-hidden-text`。

## 问题 4：明文存储候选的写入就在候选行上

`storePersist.js:32` 和 `auth/actions.js:20`（CWE-922）的候选行就是 `window.localStorage.setItem(...)`，但模型的链节点没有用 sink 角色重复这一行，存储合同一直报“未提供实际写入语句”。

修复（`ai/storage_evidence.go`）：候选自身所在行如果在提供的源码片段中是可执行写入（排除注释和字符串），即视为写入证据。`AdminPassword.js:21`（`resetToken: String`，模式字段）仍然要求写入证据。

## 问题 5：H2 控制台配置按 CWE 标签走了不同合同

JavaSecurity 的 `application.yml` 中 `spring.h2.console.enabled: true`，在四次扫描中分别被标为 CWE-200、284、489、16。只有 CWE-16 进入配置类合同并被确认，其余进入污点或逻辑合同，一直待复核。

修复（`ai/agent_finding_identity.go` 中的 `H2ConsoleExposed`，扫描侧共用）：识别 properties 和嵌套 YAML 两种启用写法，无论 CWE 标签如何都按配置类弱点验证；CWE-489（遗留调试代码）加入配置类。

## 问题 6：模块源码不在扫描中，请求其目录却以“无新证据”阻塞

java `csrf/index.jsp`（CWE-79）：主机已说明 `CSRFTokenHandler.java` 所在模块没有 Java 源码；模型随后请求 `csrf/src/main/java` 目录，因目录路径没有扩展名，未被识别为“源码不在扫描中”，最终以 `no_new_evidence` 阻塞。

修复（`scan/repository_missing_path_feedback.go`）：目录下没有任何扫描文件、而上级目录有扫描文件时，同样标记为 `source_not_in_scan`。完全虚构的根路径不受影响。

## 未修改

- `index.jsx`（CWE-476，质量类）：反复请求不在上传中的 `defaultSettings/index.js`，并三次输出截断，最终输出无效。
- `ProfileAdminForm.jsx`（CWE-20）：第 4 轮链节点引用与提供的源码不一致。
- `update.js`（报价，CWE-841）：业务规则缺口与“quoteController 不存在”的本地说明同时存在，达到轮次上限。
- `PBKDF2.java`（CWE-916）：两个扫描器分别给出确认和驳回，按合并规则转为人工复核，属于设计行为。
- `package-lock.json`（CWE-1395）：依赖类候选字段不完整，只此一例。

以上都是模型输出或个案，暂不针对处理。
