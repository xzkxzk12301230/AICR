# 2026-09-11 扫描问题分析与修复

## 输入与范围

本次分析 renew/scan-tasks-20260911 的 findings、agent_checkpoints、agent_events 和 backend_logs_task_related，参考 JavaSecurity-source-security-audit-2026-09-10.md 与 monica-main-security-audit.md。仅修改 renew/backend 的 AICR；未改写历史扫描结果或部署服务。

| 项目 | 任务 | 耗时 | 原始记录 | 正式发现 | 确认/驳回/待复核 |
|---|---|---:|---:|---:|---|
| JavaSecurity | 9b0493cc-0f90-4dd5-8620-9fd60db19ef8 | 约 52 分钟 | 101 | 54 | 24 / 46 / 1 |
| Monica | f2280fa8-3889-41d8-8269-3d6bdbecfb71 | 约 63 分钟 | 278 | 186 | 1 / 91 / 1 |

Monica 的正式发现主要是工具输出：153 条许可证、30 条依赖、2 条 secret、1 条源码确认。总数不是逻辑漏洞检出率。两个项目源码 fingerprint 与上次一致，但并发等配置发生变化；本次每个项目仅一个任务，不能据此计算重复扫描稳定性，也不能把耗时变化全部归因于代码修复。

## 上次修改的效果

- Java 的 preparedStatementQuery、escapedQuery、simpleQuery 已分成独立结果，函数去重修复生效；但 simpleQuery 仍被误驳回。
- Monica 的删除 Token Scope、上传配额和重定向候选已出现；之前 AddressBookSubscription 的明文密码误报不再出现。
- 因此主要瓶颈已进一步定位到证据选取、补证协议和最终判定，而不是单纯没有扫描源文件。

## 根因与本次修复

### 1. Code-SAG 仍把相邻函数的证据当成候选证据

Java 第 67 行 simpleQuery 的最终结果中，source 却来自 CustomerController 的 escapedQuery，DataFlow 也包含 escapedQuery 的 OracleCodec。旧评分只要求同文件，距离 120 行内额外加分，容易选到邻近相似方法。

修复：评分前要求切片包含候选的精确位置，或包含由函数名及起止行明确绑定的实际函数定义。没有锚点就不把相邻切片作为该候选的传播链。回归覆盖三个相邻 JDBC 方法及不同路由，确认 simple 不选择 escaped 的入口。无法建立关系时保留未知，不制造连接。

### 2. 补证未完成却被“文件已扫描完整”转成误报

VaultController 删除候选的 evidence_recovery 显示 blocked=true、stop_reason=round_limit，但最终 rejected。逻辑判定收敛函数仅检查全局文件覆盖，没有检查候选补证是否阻塞；传统候选也未考虑 RepositoryEvidence.Complete=false。

修复：逻辑判定保留阻塞补证和不完整仓库证据的未知状态；传统候选覆盖判断也检查仓库证据完整性。模型声称 confirmed 却没有完整回答四项验证字段时，要求补齐自动验证，不将未知字段当作误报反证。明确有效防护或否定传播的结果仍可驳回。sink 门禁也不能二次吞掉这种未完成状态。

这不是把所有待复核升级为漏洞。自动验证未完成仍归入现有 rerun_required 分类，而不是要求安全人员人工验证每一条。最终有此类候选时增加任务警告，避免显示无警告完成。自动判定缓存合同提升至 v6，旧错误结论不再精确复用；不删除人工复核知识。

### 3. 合法的 Laravel 路由补证请求不受支持

VaultController 第二轮明确请求 kind=laravel_route、symbol=完整控制器名#destroy，后端返回 unsupported_request:laravel_route。此外 apiResource 的绑定不是每个动作单独一个 symbol，直接字符串匹配不足以找到 destroy。

修复：补证协议接受 laravel_route，按资源绑定目标方法解析实际动作，同时保留路由中间件组证据。不是把存在 resource 注册直接当作授权成功，仍须核对 only/except 与动作对应关系。

### 4. 配额证据检索没有找到真正使用点

UploadFile 候选已证明客户端 size 被保存，但 reason 表示缺少配额使用点。请求 files.size 的 migrations 目录被当作文件，返回 outside_scan_selection。

修复：目录/表字段请求只在既定扫描文件集合的对应目录内检索，不打开任意宿主目录；支持 quota_usage_point，检索 sum 与 quota/storage_limit/capacity 的联合使用证据。新增目录越界负例。检索找到声明仍不等于发现可利用漏洞，必须继续核对调用与数据来源。

### 5. 无关上下文抢占补证窗口

Vault 第一轮 global_auth_config 命中 lookup_reference_window；配额第一轮广泛数据库请求占用 24 个引用。当前请求确实需要的路由或配额证据容易被挤掉。

修复：具体文件/符号优先、配额使用点其次、广泛查询最后；候选相关路由通过已有语义切片提供，泛化全局授权搜索不再追加其他控制器的全部路由。不提高模型输出上限，也不取消补证预算；超限仍如实标识不完整。

## 对两份审计报告的策略调整

- Java SQL：以实际方法和对应入口为单位比较安全/不安全查询，不能继承邻近方法的参数绑定或编码器。
- Java XSS、密码日志、Cookie、密码学：继续使用现有正负例及源码证据，不以总发现数作为对齐目标。危险本地反序列化和教学密钥不等于已证明远程 RCE/生产密钥泄露。
- Monica Token Scope、邮箱验证、配额、重定向：优先补齐入口、授权配置、签发/比较/更新、消费者等决定性证据；文件覆盖完整不代表这些证据已经验证完整。
- Monica ORM 存储：继续检查实际 Model 的 setter/casts；数据库 string 列本身不能证明应用没有加密。
- Uploadcare 远端归属、持久化 URL、API/Web 权限差异仍需跨层源码证据及复扫验证；本次没有宣称全部业务漏洞已能自动确认。
- Host Header、部署暴露和依赖公告保持各自前提，不能仅按报告标题强制确认。未联网核验新的依赖公告或修复版本。

## 验证与交付边界

新增回归覆盖：相邻 SQL 路由选择、无锚点切片拒绝、资源路由 destroy 检索、目录表字段检索、配额使用点、禁止越界目录、逻辑补证阻塞保持未知、仓库切片不完整不可冒充完整覆盖。调整旧测试：缺字段的 confirmed 应成为自动验证未完成，而不是 false_positive。

验证结果：`go test ./...` 全部通过，`go vet ./...` 通过。新增 SQL 相邻路由和补证检索夹具测试通过。本轮未修改前端。

当前工作区已没有上一轮的完整 JavaSecurity-main/monica-main 源码目录；本轮使用导出中的代码证据和独立回归夹具验证，不将跳过的本地源码回放宣称为通过。未调用 SEC 服务端到端复扫，未部署。重新构建后请创建新任务，重点验收正确 SQL 入口、Token Scope 补证、配额使用点及未完成状态；历史任务结果不会被本次源码修改自动改写。
