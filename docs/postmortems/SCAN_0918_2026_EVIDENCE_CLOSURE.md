# 0918-2026 扫描导出：自动补证分析与修复

分析日期：2026-09-21。数据目录：`renew/scan-tasks-since-0918-2026`。
修改目录仅为部署版本 `renew/backend`；没有修改根目录旧版本、线上数据或已有扫描结果。

## 1. 实际结果

| 项目 | 状态 | 正式发现 | 其中 AI confirmed | needs_review | 自动验证未完成警告 |
| --- | --- | ---: | ---: | ---: | ---: |
| JavaSecurity | completed | 62 | 32 | 1 | 0 |
| IDURAR | completed_with_warnings | 93 | 9 | 12 | 11 |
| JSHERP | completed_with_warnings | 20 | 13 | 145 | 124 |
| Monica | completed_with_warnings | 146 | 2 | 19 | 9 |
| QMS | completed_with_warnings | 1168 | 51 | 1948 | 1344 |

正式发现还包括确定性工具的 `not_required` 结果，不等于 AI 确认数。
needs_review 不全是执行失败，也不表示这些候选都应由人工判定。
QMS 本次完成，耗时约 7 小时 43 分；不能与上一批因 Git 拉取问题没有进入扫描的 QMS 直接比较检出率。

相对 `0918-1121`，IDURAR 补证警告 17→11，Monica 10→9；JSHERP 100→124，确有退化，不能说上次修改已解决。

## 2. 从真实轨迹确认的原因

### 2.1 局部片段被错误扩展为整文件

旧 `evidencePages` 把任何 `Truncated=true` 的参考都解释成整文件读取。
JSHERP 的 `translate.js:5484` 定点请求因此从文件头开始分页；续读又丢失行号。
另一个候选请求不存在的 `SecurityConfig.java`，目录回退拉入 Account、Depot、DepotHead、DepotItem、Function 等无关 Controller；分页再将它们全部展开。
该候选四轮输入引用数从 2 增长到 68，最终耗尽轮次/输入窗口。
这是上一轮分页改造带来的范围扩张缺陷。

### 2.2 补证要求不是来自实际缺口

缺少结构化缺口时，代码会生成固定清单。
日志中的 DOM XSS 被追加 service_callee、global_auth_config、database_constraint；Node 授权问题被追加 MyBatis mapper/tenant 类要求。
不存在相应架构组件时，反复检索当然不能闭合。

### 2.3 已存在源码没有按正确类型解析

- Mongoose 的 `Invoice` 注册名被当作 JavaScript 函数；已有准确路径时反而跳过模型纠正。小写 `invoice.js` 也可能无法定位实际注册。
- 中间件目录请求没有解析到实际 `index.js`。
- `Gate::define('vault-editor')`、`Policy#vault-editor` 被当作方法名。
- JavaScript 的目标函数在 240 行之后时，仍可能只提供文件前 240 行。
- Monica 请求的 `CheckAbilities` 实际是框架中间件注册；猜测应用内同名文件不能找到依赖实现。

### 2.4 还有独立的资源/覆盖限制

- Confirmer 对已进入 Analyzer 的候选再施加固定 128 条窗口；QMS 导出中的无补证轨迹 needs_review 记录有 129 条带 `confirmer_budget_deferred`。
- QMS AI 源码输入覆盖 4846/10207 个文件、8494/13855 个分片；5361 个文件被 32 MiB 聚合输入保护上限排除。
- Code-SAG 在 15 分钟保护上限处结束：9577/10339 个文件，762 个 stage_interrupted。
- 这不等于 Java/PHP 语义索引也只覆盖了上述数量：其检查点显示 4164/4164 个文件、19776 个方法。

## 3. 本次代码修改

1. 续读使用结构化 `line/end_line` 范围，保留方法/查询的边界与稳定分页指纹。不再把局部片段或目录提示升级为整文件任务。
2. 未知路径回退只提供有限的真实模块配置、Filter/Interceptor 上下文，不再读取一批无关 Controller。
3. Prompt 装包遗漏的新证据行段继续排队；“检索到了”不等于“已经送入模型”。
4. 本地 resolver 模式下不再生成固定框架缺口清单；无明确请求时先读取候选实际操作，再由模型提出有依据的精确请求。模型明确提出的缺口仍保留。
5. 修复已有/大小写路径的唯一 Mongoose 注册解析、选定目录的唯一 index 模块、精确 Gate ability 注册与配置项检索。
6. JS 明确声明按真实声明行段提供，重名作用域不任意选择；整模块需求显式分页，避免文件头冒充目标函数。
7. 无法解析的精确符号返回诊断和请求位置上下文，缺口仍然保留。框架中间件返回真实命名空间注册，明确“注册不等于实现”。
8. 移除 Confirmer 的额外 128 条隐藏截断。已准入且符合独立复核条件的候选均排入队列，仍受 worker/提供方并发、取消和每候选补证预算约束。
9. 补证轨迹升级为 `evidence-recovery-v3-scoped`；精确判定缓存升级为 `aicr-exact-verdict-v14-scoped-evidence-closure`，避免复用旧契约结果。

未提高补证轮数、每候选请求额度或 LLM 输出上限，没有将未知状态自动改成误报/确认，也没有隐藏警告。

## 4. 验证与验收

新增回归覆盖：5484 行定位、不跨范围续读、不拉无关 Controller、Mongoose 实际/小写路径、错误模型不替换、目录 index、Gate ability、JS 文件后半段声明、框架注册不冒充实现、无默认框架清单、200 条已准入候选不再被隐藏截断。

本地验证：`go test ./...` 全部通过，`go vet ./...` 通过。未调用公司 SEC 模型重跑线上任务，未进行生产部署。

重新构建并部署 backend 后，使用新任务检查：

- 补证轨迹版本应为 v3；续读请求应有原始行段，不应由某个不存在的 SecurityConfig 引出一批无关 Controller 全文。
- 本地 resolver 不再自动给 DOM XSS 添加数据库/Mapper/租户插件清单。
- 已准入候选不再因固定 128 条 Confirmer 上限产生 `confirmer_budget_deferred`。
- 统计应区分已确认、确定性工具发现、真实外部证据缺口和执行未完成；不能只看警告总数。

## 5. 明确的剩余边界

本地回归不等于线上 SEC 模型重扫，不能据此承诺所有项目警告归零。
本次保留用户配置的 AI 深度复核准入上限，也保留 32 MiB 聚合输入和 Code-SAG 超时保护。上述 QMS 覆盖缺口不会仅因这次补证修复而自动变成全覆盖。
若要保证大型项目全量源码覆盖，仍需把聚合源码输入改为可续跑的分窗口/磁盘支撑队列，而不是简单移除内存保护或无限增加模型轮次。
真正不在扫描范围的依赖实现、外部服务、运行时业务约束必须补充证据；不能通过改状态消除。
已有任务结果不会自动回写，部署后需新建扫描验证实际改善幅度。
