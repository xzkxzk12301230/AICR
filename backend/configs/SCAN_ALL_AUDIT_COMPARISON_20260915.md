# AICR 五项目扫描对比与修复记录（2026-09-15）

## 1. 范围与结论

输入为 `renew/scan-tasks-all-20260915` 中实际存在的五个任务目录，检查了任务摘要、发现明细、Agent 事件及检查点，并参考以下既有审计报告：

- `renew/JavaSecurity-source-security-audit-2026-09-10.md`
- `renew/monica-main-security-audit.md`
- `renew/JSHERP-source-security-audit-2026-09-10.md`
- `renew/IDURAR-ERP-CRM-source-security-audit-2026-09-11.md`

导出索引提及 35 个任务，其中包含 30 个软删除历史任务；本目录实际只有五个当前任务的完整子目录，不能据此计算所有历史轮次的稳定性。本次没有重新取得这些项目的完整源码执行端到端扫描，也没有把既有审计报告的判断直接当作自动确认结果。

修改仅在部署版本 `renew/backend` 内；没有修改根目录的旧 backend/frontend，没有修改导出结果或线上数据库。

本轮发现并修复的主要问题：

1. 已有源码证据的 Java SQL 注入，在最后的参数传播检查中被错误拒绝。
2. 大仓库 Recon 串行等待模型规划数小时，但下游实际使用的是另一份确定性规划。
3. LLM 返回拒绝请求/403 后，调度器仍把整个任务重新运行一次。
4. Laravel、Java、JavaScript 的框架证据检索缺口，导致已有候选无法完成自动复核。
5. `raw()` 的上下文混淆、Vue 动态链接协议判断缺失、邮箱验证令牌假设识别不足。

## 2. 实际结果口径

| 项目 | 状态 | 正式发现 | confirmed | not_required | 待复核 | rejected | 导出发现总行数 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| JavaSecurity-main | 完成，有警告 | 63 | 33 | 30 | 2 | 39 | 104 |
| monica-main | 完成，有警告 | 185 | 0 | 185 | 8 | 89 | 282 |
| jshERP-master | 完成，有警告 | 17 | 12 | 5 | 138 | 230 | 385 |
| idurar-erp-crm-master | 完成，有警告 | 93 | 5 | 88 | 13 | 85 | 191 |
| QMS | 失败 | 0 | 0 | 0 | 0 | 0 | 0 |

这批数据的正式发现数等于 `confirmed + not_required`，没有复现过去提到的同口径计数不一致。`not_required` 是不要求该 AI 确认流程的发现，不能算成 AI 已确认的源码漏洞。尤其 Monica 的 185 条不能解释为检出了 185 个业务代码漏洞。QMS 的 0 是任务失败后没有最终发现，不是源码没有漏洞。

JSHERP 待复核 138 条，远高于正式发现 17 条，且任务包含一次失败重试。Java、Monica、IDURAR 也存在证据恢复不完整；不能单纯靠把这些候选改成 confirmed 来降低人工工作量。

## 3. QMS 性能和失败根因

任务：`f5b3f6ad-eefa-4f93-a2df-3a22a557714d`。

### 3.1 不影响下游规划的 Recon 消耗数小时

第一轮 Recon：9 月 14 日 15:55:14 至 20:01:53，约 4 小时 7 分钟；模型路径审阅 3,584，回退规划 7,542。第二轮 Recon：23:51:18 至次日 01:35:20，约 1 小时 44 分钟；模型路径审阅 4,608，回退规划 6,518。总路径 11,126。

代码核对发现：模型逐批输出的 Recon 规划主要用于诊断，下游通过 `downstreamReconPlan` 实际消费 `stable_recon_plan`，即全路径确定性规划。这些串行模型等待并没有改变下游使用的规划。

修复：路径超过 2,048 时默认使用本地全清单规划，沿用同一份下游确定性规划。元数据明确标记 `deterministic_full_inventory`、模型审阅路径为 0、本地规划路径为总数；展示文案不把路径规划冒充源码扫描。内部 `recon_mode=llm` 可保留模型规划路径，当前没有新增前端配置项。

没有减少 Scanner 文件输入、源码分片或 Analyzer 候选，也没有压缩各阶段模型输出上限。省下的是上述冗余规划等待，不保证整个 QMS 扫描会缩短到某个固定时长。

### 3.2 拒绝请求导致整个任务重跑

QMS 两轮均在 LLM 403 后失败：第一轮实际运行约 8 小时 7 分钟，第二轮约 6 小时 4 分钟；还不含此前排队时间。JSHERP 也有同类 403 后重跑。

原始错误包含 `LLM provider request denied`、`LLM error 403` 和 `bad_response_status_code`。新错误文案没有被调度器原来的不可重试名单识别，造成整任务重试。

修复：将明确的提供方拒绝、LLM 401/403、上传源码已不存在归类为不应整任务自动重跑；保留 429、503、连接重置等暂态错误原有重试行为。

注意：403 是网关/上游返回的拒绝，日志不足以断定为 API Key 错误。本次修复的是 AICR 的重试分类，不能修好外部网关。需要网关方按任务时间、请求标识核查实际上游状态、授权策略及配额等信息，修正原因后再重新扫描。

### 3.3 仍需持续优化的成本

- Scanner 第二轮约 13 个批次，而第一轮约 417 个，说明已有批次恢复生效，不能概括为完全没有断点续扫。
- 第一轮业务逻辑准备约 9 分钟，第二轮约数秒，已有缓存复用有效。
- 候选种子约 12,729–12,732 条，Analyzer 仍有大量模型工作。这次没有用截断候选来掩盖处理成本。
- 约 9,732 条 repository_evidence 准备进度事件、3,808 个小窗口检查点，部分耗时几乎为零；事件/检查点写放大仍可进一步合并，本轮未修改其持久化语义。
- Semgrep 两轮均返回部分结果和错误，TruffleHog 两轮均触发 600 秒超时并保留部分发现。不能把部分完成标成完整扫描；本次没有全局排除第三方目录或关闭扫描器来消除警告。

## 4. 与四份人工审计报告对照的代码修复

| 项目/审计锚点 | 本次观察 | 修改及边界 |
| --- | --- | --- |
| Java：`CustomerService.simpleQuery` SQL 注入 | 67 行拼接、69 行 queryForList；模型确认后门禁因参数传播不足拒绝 | 使用本地索引的精确接收者及签名调用边，映射 caller 实参至 callee 形参。要求路径、行号、调用表达式、方法正文均相符，不接受同名函数或模型描述代替证据 |
| Java：参数化查询安全反例 | `preparedStatementQuery` 51 行通过独立参数绑定；旧防御识别仅支持 prepareStatement/setString 等 | 补充绑定到同一函数、同一 SQL 常量变量、当前 JdbcTemplate 调用的防御识别；SQL 拼接、重赋值、其他查询不算当前调用的防护 |
| Monica：只读 Token 删除 Vault | 候选存在，但 route/middleware 等证据不足 | 补全 fluent `Route::middleware(...)->apiResource(...)`、复数 resource 注册及控制器构造函数中间件证据；保留 only/except 原文供复核，不把“存在中间件”当作权限充分 |
| Monica：Feed/上传元数据持久化 URL XSS | Vue 框架提示过分依赖 v-html/innerHTML | 补充持久化动态 href 的候选规则与协议校验提示；文本/属性转义不再直接作为该 URL sink 的防御。仍需来源、存储传播、协议控制证据 |
| Monica：邮箱 verification token | 只识别属性赋值，不识别数组更新；单纯提及 verification_token 可压掉候选 | 识别 verified_at 数组更新；令牌比较需真实比较/hash_equals/相关查询约束，不能把变量名称出现当防御。候选仍检查父服务、调用者、路由签名 |
| Monica：普通 DB raw 调用 | 通用 raw 正则可能把 SQL 表达式当 HTML sink | 内置 XSS 规则按 HTML/模板输出上下文识别 raw，排除单独 DB::raw/knex.raw；这不是关闭 SQL 注入检测 |
| JSHERP：角色权限、重置密码、租户控制 | 大量候选卡在 Filter/TenantConfig 全局上下文 | 增加 Servlet Filter、MVC Interceptor、AOP、过滤器注册和租户插件 Bean 的源码绑定；鉴权和业务授权仍分开判定，不因为有登录 Filter 就判安全 |
| IDURAR：下载路由、认证中间件、模型范围 | 精确请求当前 JS 文件里的函数会被当成导入别名查找失败 | 支持该文件真实声明的函数/符号，导入别名仍优先解析导入定义；模型作用域类请求沿真实导入边取证，不猜测不存在的文件 |

已有的 Host 信任、上传配额、开放重定向、重置令牌、租户/对象授权等候选策略保留。本轮并未完成四份人工报告的逐项端到端召回认证，也没有按报告给每个项目写死“必报漏洞”。

例如固定文件反序列化、库版本风险和实际远程利用条件需要分别判断；OracleCodec 与目标数据库不一致也不能只凭“使用了编码”断定安全或只凭“编码可能绕过”强行确认。尚缺框架/数据约束/覆盖证据的候选仍应保留待复核，而不是批量放行。

## 5. 缓存与变更入口

- 最终精确判定缓存版本提升至 `aicr-exact-verdict-v8-indexed-flow-framework-controls`，避免复用旧门禁结论。
- Scanner 发现缓存提升至 `scanner-discovery-v5-url-protocol-evidence`。
- 业务逻辑准备缓存提升至 `logic-graph-v5-token-binding`。
- 内置规则更新通过现有服务器启动时的内置规则同步生效，不覆盖用户自建规则。

主要代码入口（相对 `renew/backend`）：

- `internal/services/ai/agent.go`：大仓库 Recon。
- `internal/services/scan/scheduler.go`：整任务重试分类。
- `internal/services/scan/indexed_taint_binding.go`、`jdbc_sql_defense.go`、`scanner.go`：污点传播及防御门禁。
- `internal/services/scan/repository_semantic_frameworks.go`、`repository_semantic_evidence.go`、`repository_java_controls.go`、`repository_evidence_lookup.go`、`repository_evidence_javascript.go`：框架证据。
- `internal/services/scan/scanner_php_trust.go`、`scanner_framework.go`、`scanner_evidence.go`、`cmd/server/main.go`：假设、提示及规则。

## 6. 验证

新增可移植回归包括：SQL 实参映射及错误调用反例；403 不整任务重跑、暂态错误仍重试；Laravel fluent/plural resource；Java Filter/租户配置；JS 本地声明、导入优先级及伪造符号；邮箱数组更新；Vue 协议防御；DB raw 非 XSS；11,126 路径 Recon 不调用模型且下游规划一致。

额外只读回放本次 Java 导出原始证据：

- `CustomerService.java:67`：HasSource=true、HasSink=true、Connected=true、Defended=false；删去索引证据后仍不能凭空连通。
- `CustomerService.java:51`：Connected=true、Defended=true，正确保留参数化绑定的安全结论。
- 该回放没有修改导出结果或数据库，也不等价于重新调用 Analyzer/Confirmer 完成了一次生产扫描。导出不存在时回放测试会跳过，可移植测试不依赖导出。

验证结果：`go test ./...` 全部通过；`go vet ./...` 通过；变更 Go 文件格式检查通过。全量回归期间发现的 JS 导入优先级兼容性问题已修复并重新验证。未执行生产扫描、网关联调、Docker 构建或 race 检测；本机缺少相应 CGO C 编译环境。

## 7. 部署后验收

1. 从 `renew` 构建/更新后端；本轮未改前端，无需为本轮单独改前端页面。
2. 先让网关方核对本次 403。出现新的拒绝时应中止当前任务并说明原因，不应立即整任务重跑。
3. 新建 JavaSecurity 扫描，核对 simpleQuery 真阳性及 preparedStatementQuery 安全反例，不能只比较漏洞总数。
4. Monica 重点检查 Vault destroy、持久化链接、verified_at 更新是否取得完整路由/调用证据；JSHERP 检查实际 Filter/租户配置是否进入证据包；IDURAR 检查当前文件认证函数能否被精确解析。
5. QMS 的 Recon 日志应显示本地全路径规划，随后进入源码扫描；继续分别统计源码扫描、候选验证、证据恢复和外部工具耗时。
6. 旧任务中的持久化判定不会被本次代码更新自动重写。需要新扫描验证召回率、待复核比例和总耗时；不能宣称现有 138 条待复核已全部自动解决。
