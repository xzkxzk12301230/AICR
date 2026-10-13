# 2026-09-10 JavaSecurity / Monica 扫描对照与修复

## 范围

分析 `renew/scan_exports` 的三个任务，并对照 `renew/JavaSecurity-source-security-audit-2026-09-10.md`、`renew/monica-main-security-audit.md` 及本地源码。仅修改 renew/backend 的 AICR 扫描实现和测试；没有修改靶场源码、历史扫描结果、数据库或部署服务。

| 项目/任务前缀 | 耗时 | 最终状态 | 原始记录 | 可报告 | AI 确认 / 驳回 |
|---|---:|---|---:|---:|---:|
| Java / b5a2584f | 66 分 31 秒 | 有警告 | 87 | 55 | 25 / 32 |
| Java / 6fca695a | 36 分 55 秒 | 完成 | 91 | 58 | 28 / 33 |
| Monica / bd95bafb | 125 分 13 秒 | 完成 | 303 | 164 | 1 / 139 |

可报告数量不等于源码确认数量。Monica 可报告记录为 132 条 license、29 条 dependency、2 条 secret 和 1 条源码确认结果。Java 两次 source fingerprint 相同，但第一次有失败批次，不适合直接用 55/58 的差值计算模型稳定性。

## 已定位的问题与修复

### 1. Java SQL 注入被错误合并和缓存

`CustomerService.simpleQuery` 的拼接 SQL 候选在 AI 初步报告中被确认；最终第 67 行却是 rejected。结果中保留的 reason 明确包含 confirmed/rejected 冲突，随后 sink 证据门禁判为误报，再命中同源码误报缓存。数据流还混入相邻 escapedQuery 的证据。

根因：语义去重以相同 sink、规则编号、代码片段等加分，未排除不同函数。preparedStatementQuery、escapedQuery、simpleQuery 共用 JDBC API，安全性却不同。

修复：不同函数名称或不同函数体、不同位置的发现不再语义合并；确认/驳回冲突不能直接通过 sink 门禁转成误报；精确判定合同版本提升到 v5，使旧版自动判定缓存不再复用。真正同一函数内的规则/LLM 重复发现仍可合并。冲突保留待裁决，不直接升级为确认。

### 2. Monica 唯一源码确认结果遗漏了加密防护

`CreateAddressBookSubscription.php:64` 被确认“明文存储密码”，理由仅看到了 `AddressBookSubscription::create`。实际 `app/Models/AddressBookSubscription.php:128-132` 的 password Attribute setter 调用 encrypt，getter 调用 decrypt。

修复：仓库语义索引新增 model_attribute_transform，收集 Attribute 返回方法、旧式 setXAttribute、casts 方法及 $casts 属性；通过引用的实际 Model 关联到候选证据，persistence_mapping 检索也能返回。验证提示明确区分 hidden、加密 setter、encrypted cast 和绕过 ORM 的 raw 写入。不会把任意同名字段/其他 Model 的加密当成有效防护。

### 3. PHP/Laravel 业务边界缺少稳定候选

新增四类通用源码候选，匹配框架语义而非项目名或固定文件路径：

- middleware 写权限列表使用 delete，实际资源控制器定义 destroy。
- startsWith(getSchemeAndHttpHost()) 被当作重定向 Origin 校验。
- 文件 size 仅 required|integer，直接持久化调用方 size。
- 接收 required|uuid 后修改 verified_at，当前服务未发现令牌绑定比较。

每个候选携带原始行号、实际语句、需要满足的业务约束和具体反例检查要求。补齐验证规则与敏感效果位于不同函数时的独立函数上下文，避免把保存函数正文错误地标注到验证函数的行号。

这些候选仍需核对真实入口、全局中间件、调用方校验、数据库约束，不能仅凭局部缺少校验自动确认。离线源码回放已验证四个对应位置能生成候选，不代表已经完成真实 LLM/动态验证。

同时强化发现/复核策略：跟踪持久化 URL 到 Vue href 的协议防护、上传 UUID 到服务端凭据删除操作、API 与 Web 对象权限边界；不将当前用户归属校验等同于 Token Scope 或邮箱所有权校验。

### 4. 超时恢复未识别标准 deadline 错误

Java b5a2584f 的两个 16 分片批次报 context deadline exceeded。已有拆批恢复仅匹配若干 HTTP 超时字符串，漏掉标准/包装后的 context.DeadlineExceeded。

修复：识别 errors.Is(err, context.DeadlineExceeded)。父任务仍存活时按既有逻辑缩小批次重试；父任务取消/到期仍停止，不能无限重试或取消用户的超时限制。没有降低模型输出上限。

日志不足以判断是网关绝对超时、客户端请求时限还是上游模型慢；本次修复的是 AICR 可证实的恢复分类缺口，不宣称解决网关全部超时。

### 5. 前端组件误触发服务端批量赋值规则

Monica 导出有多处 Vue 表单被内置 Mass assignment from request 规则命中后驳回。对该内置规则排除 Vue/Svelte/HTML/JSX/TSX 展示组件，保留 JS/TS 后端覆盖；不修改用户自定义规则的适用范围。

## 审计报告如何作为基准

| 审计项 | 本轮处理 |
|---|---|
| Java 拼接 SQL | 修复不同函数混并、冲突门禁和旧缓存复用；保留参数化方法负例 |
| Java Servlet/JSP XSS、密码日志、Cookie、弱密码学 | 已有规则和结果；强化不得因教学目的、protected 名称或 CSP 就判安全 |
| Java 本地 readObject | 区分危险编码模式和可远程利用链，不能为了对齐报告而强行确认 RCE |
| Monica Token Scope、Origin 前缀、邮箱验证、配额 | 新增确定性候选和离线正负例 |
| Monica 上传远端归属、存储型链接、API/Web ACL | 增强跨层发现与反例检查；仍需复扫检验覆盖和确认率 |
| Monica ORM 加密 | 补充隐式加密证据，纠正“create 收到明文就等于数据库明文”的策略 |
| Host Header、依赖公告、开发环境暴露 | 保留部署条件与公告核验要求，不直接采用报告严重级别或未经验证的修复版本 |

两份审计报告包含确定问题、条件风险和安全加固项，不能把其每一行都作为“必须自动确认”的真值，也不能用检出总数代替准确率。

## 验证与复扫

新增测试覆盖：不同 Java 函数不合并、冲突不判误报、PHP 四类正例/防护负例/注释负例、四处 Monica 原始源码回放、Model setter/cast 关联与检索、内置规则前后端范围、包装 deadline 与 cancellation 区别。

本地验证结果：`go test ./...` 全部通过；`go vet ./...` 通过；`go test ./internal/services/scan -run TestAudit -v` 的本地源码回放通过。本轮未修改前端。

重新构建部署后创建新任务；本次没有改写历史结果。验收重点：SQL 不再与邻近方法串证据、密码候选能看到实际 setter、四类业务候选出现并有真实位置、无证据确认数不增加、缺失批次仍如实告警。记录最终 verdict 与阶段初步报告，不能只比较标题数。未调用公司 SEC 服务进行端到端复扫，因此不承诺实际检出率或扫描耗时提升比例。
