# 2026-09-11 四项目扫描对照与修复

## 范围与口径

- 输入：`renew/scan-tasks-all-20260911` 中 JavaSecurity、Monica、JSHERP、IDURAR 的任务摘要、发现及补证轨迹。
- 参考：`JavaSecurity-source-security-audit-2026-09-10.md`、`monica-main-security-audit.md`、`JSHERP-source-security-audit-2026-09-10.md`、`IDURAR-ERP-CRM-source-security-audit-2026-09-11.md`。
- 修改范围：部署版本 `renew/backend`。未修改旧目录代码、历史扫描数据、网关或凭据；未发起付费 LLM 扫描。
- 审计报告是待验证基线，不是可直接写入已确认结果的答案。部署条件、模型加密转换、实际权限边界仍须核实。

## 最新一轮结果

| 导出目录 | 状态 | 摘要正式发现数 | 导出全部记录 | confirmed | needs_review | rejected |
|---|---|---:|---:|---:|---:|---:|
| java-10h50 | completed | 62 | 107 | 32 | 0 | 45 |
| monica-main-10h50 | completed_with_warnings | 185 | 283 | 0 | 10 | 88 |
| idurar-erp-crm-master-13h45 | completed_with_warnings | 89 | 193 | 1 | 15 | 89 |
| jshERP-master-13h45 | failed | 0 | 0 | 0 | 0 | 0 |

三个验证状态不是所有记录的完整分区：另有工具结果等其他状态，不能把正式发现数当作 AI 确认数。needs_review 也需继续区分真实人工决策与自动补证失败。

Java 10h44 的 confirmed 为 33，10h50 为 32；Monica 两次 confirmed 都为 0，待补证数量却不同。总数相近并不代表漏洞身份和判定稳定。09h00 的摘要正式数与后续运行口径有差异，不能直接用它计算召回率。

## 已定位并修改

### 1. 证据类型被发现工具名称覆盖

Monica `SocialiteCallbackController.php:30` 开放重定向来源包含 `logic_semantic`，被强制要求业务入口/对象/提交节点。日志中出现模型说明存在重定向风险，随后报 `logic chain_nodes must identify...`，最终被误报门禁驳回。

- CWE-601 无论由哪个发现工具产生，都使用重定向污点证据合同，不强制业务对象链。
- 确认结果若结构校验失败，增加 `automated_verification_incomplete`，保留自动验证未完成状态，不能以格式失败证明安全。
- 提示词要求绕过示例必须真实满足前缀校验且改变有效 origin；任意外部网址不是有效反例。没有可核验传播链仍不确认。

### 2. Node.js 跨文件补证缺失

IDURAR `backend/src/app.js:42` 下载路由补证实际返回：

```
local_lookup_unresolved:global_auth_config::
local_lookup_unresolved:service_callee::
added_references: 0
outcome: no_new_evidence
```

- 新增选定源码范围内的 JavaScript/TypeScript 字面量 require/import 引用检索。
- 支持相对模块、index 模块和最近 package.json 明确声明的 `_moduleAliases`，不猜测同名文件或动态加载目标。
- 提供两跳模块引用，以及授权查找时的反向路由挂载上下文；缓存引用图，保持排序稳定。
- 排除注释、字符串示例、未选中的文件和越界路径；保留引用数量/片段截断标志。
- 明确“模块引用是定位线索，不是调用可达或鉴权生效的证明”。长模块、动态 require、未声明别名仍可能需要后续补证，不能据此声称实现完整 Node.js 语义调用图。

### 3. 固定密码经过哈希后被错误驳回

IDURAR `backend/src/setup/setup.js:18`：

```
const passwordHash = newAdminPassword.generateHash(salt, 'admin123');
```

模型已识别默认密码，但最终门禁给出“仅发现运行时敏感键名读取”。原规则不认识此密码哈希入参。

- 补充密码对象 generateHash、bcrypt.hash/hashSync、passwordEncoder.encode 的字面量密码识别，同时用于上下文检查和最终门禁。
- 不将动态环境变量、普通哈希算法参数、注释或字符串示例当作固定密码。
- 哈希固定密码不是防御；生产账号是否仍使用默认值则另行验证，不自动宣称生产账号可接管。

### 4. 配额补证未命中真正消费点

Monica UploadFile 的第一轮仅请求 database_constraint，加入 24 条引用；第二轮又请求整个类及迁移，出现窗口/片段限制。虽然已证明请求 size 被存储，却没有拿到容量消费点。

- 对 `upload_quota_integrity` 候选自动优先请求 `quota_usage_point`。
- 聚合 size 与 storage_limit 比较允许在不同文件中查找，不再要求同文件同时出现。
- 优先返回聚合所在完整方法，防止长文件前 240 行不包含目标语句。
- 不把两个独立匹配点假定为同一业务链，仍需验证账号范围、调用关系及实际约束。

### 5. 认证令牌检测及业务误报约束

- 新增实际 shortid 导入与 reset/recovery/verification/password token 赋值的确定性候选（CWE-338），输出中文名称、位置、验证目标及修复建议；普通文件 ID 不触发。
- 该密码学原语不使用业务对象链合同，仍由 AI 核验其凭据用途和防护，不能直接推断账户接管。
- 复核策略增加：身份认证不等于功能授权；租户身份不等于对象权限；管理员录入付款金额本身不等于价格篡改；有 fileFilter/随机文件名不等于文件内容安全。
- Java 仍保留不同 SQL 方法的独立证据；最新结果中 simpleQuery:67 已确认，preparedStatementQuery:51 已驳回。escapedQuery:59 的编码器/数据库兼容性属于需具体核验的分支，不能复用兄弟方法的结论。
- JSHERP 的用户识别过滤器、重置他人密码、角色修改等基线用于明确功能权限边界的复核指导，不预置“无权限检查即确认”的规则。

### 6. 错误说明及附带问题

- JSHERP 原始错误为 HTTP 403、`openai_error/bad_response_status_code`。这不能单独证明 API Key 失效，也不能判断是网关策略、权限还是上游拒绝。
- 保留致命拒绝时停止任务的行为，修正错误说明为结合状态码检查凭据、额度、网关及上游，避免无意义重试和输出未复核结果。
- 修正框架名称子串匹配：PHP 中 login/original 不再被识别成 Go Gin。
- 精确判定缓存合同升级到 v7，避免新扫描复用旧门禁造成的判定。

## 回归与边界

新增/扩展回归覆盖：重定向合同、配额请求优先级、240 行以后的容量聚合、Node 路由/控制器双向补证、声明别名、注释与动态引用负例、固定密码哈希及最终门禁、短令牌正反例、Gin 误识别。

验证结果：在 renew/backend 执行 `go test ./...`、`go vet ./...`，均通过。

本次验证使用本地单元/集成测试及导出片段，不是四项目的新一轮 SEC 实扫。当前工作区未发现四项目完整源码树，无法给出修改后的真实召回率或承诺所有审计项都已检出。报告中条件风险也不能机械地计入确定漏洞分母。

部署后验收：

1. 重构建并部署 renew/backend，新建扫描；历史结果不会自动重判。
2. 先由网关负责人核对 JSHERP 403 请求的上游状态、拒绝策略及权限，恢复后再评估该项目召回率。
3. 每项目按同源码、配置、规则版本重复三轮；按文件+函数+漏洞类型比对候选发现、确认、反证驳回、自动补证失败四阶段，不仅对比总数。
4. 重点检查默认管理员密码不再被“运行时键名”规则驳回，下载路由不再零引用，配额补证是否返回真正消费方法，重定向不再报业务链结构错误。
5. 仍缺本地证据的项继续进入自动处理队列；真正依赖部署、网关或产品权限设计的项明确说明需要什么人工信息，不隐藏或批量确认。
