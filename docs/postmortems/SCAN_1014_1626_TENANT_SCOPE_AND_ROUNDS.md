# 1014-1626 导出分析：前端链路接通后的轮次上限与租户隔离

分析日期：2026-10-15。导出包：`scan-tasks-since-1014-1626`，包含 idurar `ab7f9a5e`（5h21m）和 java `77cb4e60`（1h07m）。快照中的策略为 `sec-completion-recovery-v8-...`、`blind-source-contract-v3-...`，检索策略以 `...-symbol-references-declared-aliases-upload-state-20261014` 结尾，说明 PR #9 已部署。

## 与上一轮（1014-1009）对比

| 项目 | idurar 上一轮 | idurar 本轮 | java 上一轮 | java 本轮 |
| --- | ---: | ---: | ---: | ---: |
| 补证未完成的候选 | 6 | 4 | 2 | 0 |
| 业务链未完成 | 12 | 18 | 0 | 1 |
| 其中达到轮次上限 | 3 | 9 | 0 | 0 |
| 其中没有新增源码 | 6 | 4 | 0 | 1 |
| 未知检查 | 44 | 31 | 0 | 1 |

上一轮的修复都已生效：
- 失控修复：全部任务中，采样修复 449 次里 430 次给出结论；关闭思考的兜底 18 次全部给出结论。
- `forgetPassword.js`（CWE-330）已按算法类确认。
- java 的两个注释节点候选、`MD5.java` 都已闭合。
- 引用检索和“上传源码中不存在该文件”的反馈都出现在业务链轨迹中。

网关在 16:39、20:30、20:34、20:54 出现 502、503 和 SSE 中断，均被重试吸收，没有任务单元因此失败。

## 问题 1：前端链路接通后，业务链撞上 8 轮上限

`@/` 别名解析后，前端入口的业务链可以沿着“组件 → redux action → 请求封装 → API 路由 → 通用 CRUD 控制器 → 模型”一路走完。9 条链在 8 轮时被截停，其中 7 条在最后一轮仍有新源码。

修复：轮次/调用上限由 8/10 调整为 12/14，仍是硬上限（`ai/business_chain_audit.go`）。停滞的链会先以“没有新增源码”结束，这个上限只约束仍在推进的链。

## 问题 2：租户隔离始终保持未知

18 条未完成的业务链中，有 11 条的 `tenant_isolation` 为 unknown，其中 6 条正是因此撞上轮次上限。模型的理由一致：模型定义中没有租户/公司字段，查询只按 `_id` 过滤，但“无法确认是否存在全局 mongoose 租户插件或模型级租户字段，是否多租户属于部署事实”。而提示词规定“未解决的部署事实保持 unknown”。

源码中是否存在租户作用域，主机可以直接检索：

- `scan/repository_tenant_scope.go`：检索全部扫描源码中的租户/组织/公司/工作区作用域标识，包括 tenantId、organizationId、orgId、companyId、workspaceId、multi-tenant 等。`company_name` 这类普通字段不计入。
  - 找到时，列出位置，要求按实际执行情况审计；
  - 找不到时，明确说明源码中不存在租户模型。

  结果作为 `packet.repository_facts` 随每条业务链发送；每次扫描只计算一次。
- 业务链提示词新增规则：事实表明不存在租户作用域时，`tenant_isolation` 标记为 not_applicable，并引用实际限定范围的查询或模型；按客户分实例部署不是源码缺陷，不是保持 unknown 的理由；同一部署内用户之间的隔离属于 `object_ownership`。

## 问题 3：明确缺失的模块仍被等待

4 条“没有新增源码”的链中有 3 条（Order、PaymentMode、Quote），主机已经反馈“上传的源码中不存在该文件”，但模型仍以“专用实现缺失，无法确认”保持 unknown。

idurar 后端的路由由已有模型生成，缺失的模块意味着该接口不存在。业务链提示词新增规则：主机说明“上传源码中不存在”的文件即代码库中没有这个模块，应依据实际处理该路径的代码（通用处理器、由已有模型生成的路由表）作出判断，或说明没有代码处理它，而不是等待这个文件。

## 问题 4：引用检索把字符串当成引用

`helpers.js` 的候选检索 `image` 的引用时得到 33 处，多数是上传过滤器中 `'image/png'` 这类 MIME 字符串。现在跳过单引号、双引号、反引号字符串字面量中的匹配，带转义的引号也能正确处理。

## 策略版本

- `business-chain-v6-tenant-scope-facts-12-rounds`
- `decided-candidate-or-supplied-source-12-rounds-truncation-defer-v3`
- 检索策略：`...-code-symbol-references-declared-aliases-upload-state-tenant-scope-20261015`

## 第二轮：上一版“未修改”项的复查

上一版把剩余项归为“模型的取舍”。逐条复查后，其中四项是主机侧可以修正的问题，一项需要新增约定。

### java 业务链：类头从未送达

模型三次请求 `WebSecurityConfig.java` 第 1-36 行，`symbol` 为全限定类名 `de.dominikschadow.javasecurity.WebSecurityConfig`，用于确认类上的 `@EnableGlobalMethodSecurity(prePostEnabled = true)` 是否让 `@PostAuthorize` 生效。主机每次只返回 `configureGlobal`（37-51）和 `configure`（53-73）两个方法，所以 `object_ownership` 一直是 unknown。

原因：JavaSecurity 的每个模块都声明了同名的全限定类。`qualifiedDeclarationRequest` 只对简单类名按文件过滤，按全限定名会匹配到所有模块，候选数大于 1，于是不改写请求。之后的符号分支按类名匹配到该文件的全部方法，类头和类注解从未送达。

修复（`scan/repository_inherited_lookup.go`）：全限定名匹配到多个类，且请求给出的精确文件中恰好有其中一个时，取该文件中的类，按完整类源码返回。

### idurar `update.js`（CWE-841）：业务规则无法从源码取得

盲审只能看到 CWE 身份（行为工作流执行不当），看不到“已支付发票可被修改”这类具体主张，这是有意的设计。模型四轮都在找“发票状态允许怎样流转”，最后一个缺口是 `business_rule:_发票状态的工作流不变量……未在源码中定义`。源码只能证明没有校验，无法说明产品希望怎样，继续检索也找不到。

修复：
- 业务逻辑类候选（仅限逻辑类，污点类和固有类不适用）可以用 `business_rule:<产品负责人需要明确的规则>` 声明这一缺口，提示词中写明用法和禁止用法（`ai/prompts/business_logic_verification.md`）。
- 补证达到轮次上限时，如果剩余缺口全部是显式的外部类别，结束原因为 `external_evidence_required`，不再标记为“自动验证未完成”（`ai/evidence_recovery.go`）。
- 扫描侧：逻辑类候选带有业务规则缺口时，不会因“未证明”被自动驳回，而是进入人工复核队列，原因写为“源码未定义该业务规则，需要业务方确认”（`scan/scanner_evidence_contract.go`、`scan/review_queue.go`）。

结论不变（仍是待复核，不会变成确认或误报），只是从“补证重试”变为“业务方确认”。同一文件第 11 行的同类候选已被确认。

### idurar `helpers.js`（CWE-22）：在不使用该名称的模板中翻页

模型想知道 `helpers.icon` / `helpers.image` 在哪里被调用：
- 第 1 轮请求声明本身（已提供过），主机的停滞回退检索了引用，但 `icon`、`image` 在前端大量作为 antd 属性名和 MIME 字符串出现，超过 40 处，被当作“过于通用”丢弃；
- 第 2、3 轮在 `Invoice/Payment/Offer/Quote.pug` 中请求 `icon`，主机每次返回整份模板（每轮 12 页），第 4 轮请求额度用尽。

修复（`scan/repository_symbol_references.go`、`scan/repository_evidence_lookup.go`）：
- 声明为函数的名称如果超过 40 处，改按调用形式 `icon(` 检索；没有调用时明确说明“除声明文件外没有任何文件调用它”，并注明作为值传递、动态调用无法排除。
- 在不包含该标识符的模板中请求它，直接回答“模板中没有 icon”，不再返回整份模板；如需完整模板，可不带 symbol 请求。

六次 idurar 导出中，带 symbol 的模板请求全部是 `icon`/`image`。

### idurar `emailVerfication.js`（CWE-79）：裁决引用了未提供的源码

盲审给出确认，source 节点引用 `updateProfile.js:24`（`name: req.body.name,`），但这个文件从未提供给它，它也没有请求。合同作废该节点，补证在第 1 轮后就结束：字段修复已用过，模型的 `evidence_requests` 为空，主机认为没有可检索的目标。

修复（`ai/evidence_recovery.go`）：确认或驳回的裁决中，链节点引用了已提供证据之外的精确位置时，该位置本身就是检索请求（最多 4 个）。主机取回源码后，模型必须逐字引用，才能绑定该节点。

### 合并发现上的过期标记

`forgetPassword.js` 已确认，但合并时带入了另一条重复候选的 `automated_verification_incomplete`。原因：合并时只要后到的一条有缺口就覆盖，不论哪一条的验证结论胜出。

修复（`scan/scanner_merge.go`）：缺口跟随胜出的验证结论。已确认或已驳回的结果，不再继承未完成重复项的缺口。

### idurar `AppSettingForm.jsx`（CWE-434）：仍在推进时撞上 4 轮上限

每轮都取到了新源码（1013-2114：2/4/5/5；1014-1626：9/5/1/1），模型沿“表单 → 模块 → redux action → 后端路由”一轮走一跳，第 4 轮时还没走完。最近三次 idurar 导出中，共有 6 个候选在推进中撞上上限，其中 `update.js` 和 `helpers.js` 已由上面的修复覆盖。

修复（`ai/evidence_recovery.go`）：基础仍是 4 轮。只有同时满足以下条件时才继续，最多到第 6 轮：
- 上一轮送达了新源码；
- 仍有未检索过的目标；
- 剩余缺口不全是外部类别（业务规则、部署事实无法靠检索补齐）。

6 轮与现有“每候选每阶段 6 次补证调用”的预算一致，调用成本上限不变；停滞的候选仍按“没有新证据”提前结束。

### 策略版本

- 补证：`evidence-recovery-v12-business-rule-cited-nodes-progress-rounds`
- 检索：`...-tenant-scope-class-in-file-call-sites-20261015`
