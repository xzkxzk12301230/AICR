# CRMEB 扫描告警与修复记录

`scan-tasks-since-1116-1611` 包含一次 Java 扫描和一次 PHP 扫描。两份上传源码的文件数量和源码树 SHA-256 都与各自任务快照一致。

| 历史任务 | 源码文件 | 未完成业务链 | 未知检查维度 | 自动补证未完成的候选 | 检索契约违例 |
| --- | ---: | ---: | ---: | ---: | ---: |
| crmeb-1116-16h12（Java） | 2,352 | 34 | 49 | 65 | 101 |
| CRMEB-UPPER-1116-16h12（PHP） | 3,233 | 107 | 162 | 104 | 206 |

每条业务链只有一个主停止原因。最后一次检索可以同时遇到分页、引用窗口和符号定位问题。候选补证和 Analyzer 输出校验另行计数。PHP 另有两次 Analyzer 输出缺少可识别的漏洞类型。

## 告警应如何处理

| 告警 | 处理方式与验证依据 |
| --- | --- |
| 旧检查点恢复报 PostgreSQL `42883` | 使用 `jsonb_exists` 检查 `state_json` 的顶层键，保留任务和源码范围约束。读取失败向上返回错误，防止将数据库故障当作新任务。 |
| 精确声明、路由或调用位置未送达 | 保留原始请求和目标文件，优先交付声明、调用点或显式行区间。错误的行号提示不会覆盖已识别的符号。PHP 路由字符串可以作为注册位置的上下文，未定位的声明仍记录缺口。 |
| 大文件反复分页，调用方只收到窗口上限 | 沿用每个候选的分页上限和方法目录。已定位调用点时可返回该行，整段方法的覆盖状态单独记录。 |
| PHP SQL 执行与参数绑定缺口 | 区分过程式 MySQLi 的连接、SQL 文本与绑定参数。安装器的实际执行语句可作为执行节点。查询构造器和服务转调仍需相应的执行及绑定证据。业务调用可控性也需独立证明。 |
| ORM 实现随包上传，默认依赖目录被排除 | CRMEB 模板选择 `topthink/framework` 和 `topthink/think-orm` 的 PHP 源码，保留应用源码、安装器和 SQL。依赖选择遵守用户指定的文件过滤规则。 |
| 业务规则、运行配置、外部服务或数据库约束缺失 | 独立记录所缺事实及其本地依据。项目方提供的 `business_invariants` 随对应任务进入业务链审计和验证。模板默认为空。生产配置、支付回调约束、数据库实际唯一键等应使用对应部署版本的证据。 |
| 泛化标题、否定性标题或不完整验证字段 | 仅对有明确维度或 CWE 的候选恢复类型。否定性标题本身不能作为驳回证据。缺少证明或反证的候选保留待核验状态。 |
| 模型耗尽输出预算且没有返回正文 | 当相同任务、模型路由、阶段和单元通过关闭推理恢复出结构化 JSON 后，后续请求可复用已验证的模式。拒绝参数或返回不完整结果时恢复正常处理。业务链的轮次、调用数和 token 预算继续生效。 |

## 2026 年 11 月 19 日离线复核结果

使用两个原始任务目录中的 `findings.json` 和 `agent_checkpoints.json`，以历史任务的文件选择配置回放。每个候选或业务链内的检索保持原顺序，重复记录按任务归并。

| 项目 | 历史记录的检索契约违例 | 回放的历史检索轮次 | 新回放的检索契约违例 | 单独复核的已留存违例样例 |
| --- | ---: | ---: | ---: | ---: |
| Java | 101 | 2,752 | 0 | 53 |
| PHP | 206 | 5,718 | 0 | 53 |

原包选入的源码树与 `task_summary.json` 的 `snapshot_json.source.repositories[].tree_fingerprint` 一致。Java 为 `53c07a78be742ba5c569c78e0eafb7a1b0bc3376558edb7880c8eb3c58e6ea18`，PHP 为 `73bfff9a46482cfcad3a7441de41ed3ce1f8c7014790d870d95f022bb184385b`。另行使用更新后的 PHP 模板，选入文件从 3,233 增至 3,462，增加 `topthink/framework` 的 164 个文件和 `topthink/think-orm` 的 65 个文件。

`go test ./... -count=1` 全部通过，覆盖带行号的 JavaScript 声明及其调用参数、精确区间分页、模型输出恢复和检查点读取。修正后的检查点过滤条件另在 PostgreSQL 18.6 的 PGlite 内存实例上执行，6 条样本中仅选中了目标任务、目标阶段且顶层键齐全的记录。

0 条检索契约违例表示检查器接受了此次返回的源码、导航或结构化缺口。历史业务链和候选的结论仍以原任务记录为准。本次没有生成新的在线模型扫描结果。

## 原检查点明确列出的外部补证

下表取自以 `chain_external_evidence_required` 为主停止原因的 8 个任务。管理员端和用户端使用同一份依赖时，可复用同版本的材料。其余未完成任务仍应按各自的 `missing_fact` 和检索轨迹复核。

| 原包入口 | 任务数 | 需向对应部署方或服务方核对的材料 |
| --- | ---: | --- |
| Java 管理端 `OnePassController.java:37` | 1 | 取消寄件接口允许哪些订单状态、同一订单重复取消时的处理约定及对应版本实现。 |
| Java 管理端 `SafetyController.java:44`；用户端 `SafetyController.java:44` 和 `:50` | 3 | 部署版本中 `CaptchaService.check` 与 `verification` 校验、消费令牌及处理并发重复请求的实现。原包 POM 声明 `com.anji-plus:spring-boot-starter-captcha:1.3.0`，可用部署依赖清单核对版本。 |
| PHP `adminapi/controller/Common.php:98` | 1 | 授权平台 `auth_apply` 接口处理重复提交的接口约定或实现。 |
| PHP `adminapi/controller/v1/serve/Serve.php:74` 和 `:199` | 2 | 第 74 行对应平台支付接口的重复下单语义。第 199 行对应一号通换绑手机号接口的账户归属校验、状态变更、重复提交处理及事务边界。 |
| PHP `adminapi/controller/v1/serve/Sms.php:43` | 1 | 外部短信平台对重复开通请求的业务约定。 |

## 如何复核

从 `backend` 运行以下命令。源码根目录的第一层应保留上传包中的 `crmeb_java-3.1/` 或 `CRMEB-6.0.0/`。默认采用导出任务的扫描选择配置。

```text
go test ./... -count=1
go run ./cmd/scancheck replay -export "../scan-tasks-since-1116-1611/crmeb-1116-16h12" -source "<Java 原包解压根目录>"
go run ./cmd/scancheck replay -export "../scan-tasks-since-1116-1611/CRMEB-UPPER-1116-16h12" -source "<PHP 原包解压根目录>"
```

要核对生产告警，先在已配置数据库和模型服务的扫描实例部署更新后的后端。使用原 ZIP 和原任务 `config` 新建扫描，以同一源码范围比较业务链未完成数、未知检查、Analyzer 拒收数和待补证候选数。PHP 如需补入框架实现，在 `POST /api/v1/scan/upload-zip` 的 `scan_config` 表单字段中传入 `deploy/crmeb-scan-config.json` 的完整内容，并将它记录为不同源码范围的一次扫描。项目方确认的规则可填入 `business_invariants`，运行时事实应保留独立的版本和证据来源。

## 3. 收尾加速与高并发内存优化（追加合入）

1. **收尾入库全面批量化并跳过误报图谱写入（消除上万次串行 PG / Neo4j 网络往返）**
   - `backend/internal/services/scan/scanner_persistence.go`：主表 `CreateInBatches` 批大小提升至 `100`，并替换为批量图谱/知识库写入。
   - `backend/internal/services/scan/chain_graph.go` & `backend/internal/database/graph.go`：预分配节点 UUID 并在内存中组装 `FindingChainNode` 与 `FindingChainEdge` 执行 `CreateInBatches(200)`；新增 `SaveTaskCallChainsBatch` 使用单次 Neo4j 会话 + `UNWIND` 批量写入调用链，并自动跳过 `false_positive` / `ignored` / `rejected` 项的无用图谱落库。
   - `backend/internal/services/scan/audit_info.go`：新增 `persistFindingsAuditInfoBatch` 按签名分块预查并批量 `CreateInBatches` / 单事务更新 `FindingReviewKnowledge`。

2. **扫描收尾默认仅对 `Critical` / `High` 预生成修复代码（消除中低危整函数重写长尾阻塞）**
   - `backend/internal/services/scan/finding_remediation.go`：新增 `AICR_EAGER_REMEDIATION_SCOPE`（默认 `high_critical`，可选 `all` / `off`）；非确认/模板/Trivy 项不再进入 worker 队列，中低危确认项优先复用零耗时本地确定性推导，其余标记 `deferred_on_demand` 留待详情页点击按需生成；高危修复并发度自动对齐 `max(PerTaskBurst, PerTaskConcurrent)`（上限 8 路）。

3. **精简收尾冗余全量快照与提前释放全仓索引内存（压低 20 线程及大仓库 RSS 峰值）**
   - `backend/internal/services/scan/scanner_finalize.go`：非 `stability` 模式下跳过 5 次中间态全量 `[]Finding` JSON 快照哈希写库（保留 `pre_code_sag` 与 `pre_persistence`），并将 `archiveFindingRepairSource` 移至驳回完整性检查之后且跳过已驳回误报项。
   - `backend/internal/services/scan/scanner_agent_run.go`：分片构建完成后即释放 `uncappedAgentFiles` / `entrySlices`，并在进入收尾阶段前主动清空 `semanticIndex`、`chainIndex`、`agentFiles` 引用并触发 `runtime.GC()`。
   - `docker-compose.yml` & `.env.example`：默认注入 `GOMEMLIMIT=6GiB`、`GOGC=75`、`AICR_EAGER_REMEDIATION_SCOPE=high_critical` 及并发甜点参数。
