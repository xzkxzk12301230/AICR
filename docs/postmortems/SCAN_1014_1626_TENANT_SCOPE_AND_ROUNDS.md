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

## 未修改

- **idurar 补证的 4 个候选：**
  - `helpers.js` 一个在翻阅更多模板时用完额度，另一个达到轮次上限；
  - `update.js` 的状态流转业务规则在源码中没有定义；
  - `AppSettingForm.jsx` 请求的 `routes/index.js` 不在上传中；
  - `emailVerfication.js` 的盲审没有拿到 `updateProfile.js`，模型也没有请求它。

  这些都属于模型的取舍。
- **java 业务链 1 条：** 模型反复请求已经提供过的 `WebSecurityConfig`，其余检查已判定。
- **合并发现上的过期标记：** 由多处重复候选合并而来的 `forgetPassword.js` 已确认，但 `missing_evidence` 中仍残留 `automated_verification_incomplete`，属于显示问题，只此一例。
