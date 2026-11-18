# CRMEB / CRMEB-UPPER 扫描告警全量根因修复说明（2026-11-17）

针对 `crmeb-1116-16h12`（PHP）与 `CRMEB-UPPER-1116-16h12`（Java）最新扫描日志中的业务链未闭合、Analyzer 证据约束丢弃、大文件分页/引用窗口死循环及 MyBatis-Plus SQL 确认缺口，本次修复共更新 13 个核心源码/配置文件并新增 2 组单元回归测试与 CRMEB 专用扫描配置模板。

## 1. 修复清单与对应告警

1. **修复 Analyzer 泛化标题丢弃与 CWE 字典/契约缺口（消除 `Analyzer 验证输出未通过证据约束 dropped` 及 `外部可控性` 误判）**
   - `backend/internal/services/ai/agent_finding_identity.go`：补齐 `CWE-266/354/472/602/662/799/840` 中英文标准漏洞名称，新增 `businessDimensionConcreteIdentity` 映射业务链六大维度的具体漏洞名称，并将 `CWE-840/799/662/472` 纳入业务逻辑证据识别。
   - `backend/internal/services/ai/finding_evidence_contract.go`：将 `CWE-840/799/662/472` 路由至 `business_state` 证据契约，避免业务逻辑候选被错误要求传统污点 `external_controllability` source/sink 字段。
   - `backend/internal/services/ai/business_chain_contract.go` & `business_chain_audit.go`：业务链自动合成候选改用具体漏洞类名，不再生成被 `IsGenericFindingIdentity` 拦截的 `"业务链安全风险: <dimension>"`。
   - `backend/internal/services/ai/agent_analyzer.go`：已判定 `rejected` 的假阳性或带泛化标题的业务链候选不再触发 `singleFindingAnalysisFailure` 导致阶段 `partial: true`。

2. **修复外部依赖/部署事实路由（消除 `补证计划或外部事实尚未闭合` 卡死）**
   - `backend/internal/services/ai/business_chain_audit.go`：新增 `hasBlockingExternalPacketGaps`，允许仅存在 `source_window_capped:` 或 `chain_navigation_window` 等非阻塞窗口标记的业务链正常归类至 `supply_external_evidence`，同时保留 `source_missing:` 等真实本地缺口的强阻断；扩展 `external_service:` 与 `database_constraint:` 外部缺口前缀。
   - `backend/internal/services/ai/business_chain_contract.go`：同步更新 `EXTERNAL GAP ROUTING` 提示契约。

3. **修复大文件分页上限后的检索引用窗口死循环与方法目录提示（消除 `大文件分页已达上限` + `检索引用窗口已满` 连锁空转）**
   - `backend/internal/services/ai/evidence_continuations.go`、`evidence_page_drain.go`、`evidence_recovery.go`：当文件触发 `lookup_page_cap:<file>` 时，自动清理该文件的整文件 `Continuations`、`lookup_source_continuation:<file>` 与空的 `lookup_reference_window` 标记，防止候选补证阶段（`Requests=47`）重复重排已封顶大文件。
   - `backend/internal/services/scan/repository_evidence_page_cap.go` & `repository_evidence_lookup.go`：触发 `lookup_page_cap` 时直接附带该文件已索引的 `Class#method(startLine..endLine)` 精确行号目录（最多 36 个），省去额外一轮 `search_declarations` 往返。

4. **增强 MyBatis-Plus `ServiceImpl` / 框架父类未命中导航（消除 `调用目标存在歧义` / `符号引用未定位` 重复检索）**
   - `backend/internal/services/scan/repository_lookup_navigation.go`：在 `declarationMissNavigation` 中输出 `unindexed_superclasses`（如 `com.baomidou.mybatisplus.extension.service.impl.ServiceImpl`），明确指示模型不要在本地反复重查外部 ORM 基类 CRUD 方法。

5. **支持 Java MyBatis-Plus 动态 SQL 片段与 Mapper 接口联动确认（消除 `真实 SQL 执行与参数绑定=4` 未闭合）**
   - `backend/internal/services/ai/blind_confirmation.go`：针对 `.java` 文件识别 MyBatis-Plus `QueryWrapper`/`LambdaQueryWrapper` 的 `.last`/`.apply`/`.inSql`/`.having`/`.orderBySql` 动态拼接与 `selectPage`/`selectList`/`selectOne`/`list`/`page` 执行调用组合、`@Select` 注解 SQL，以及 Java Mapper 接口调用与已提供 `.xml` `<select id="...">` 动态语句的跨文件匹配（严格限定 `.java`，不影响 PHP ThinkPHP `Db::raw` 规则）。

6. **提升大型单体仓库默认窗口与扫描参数预设（消除 `业务链导航窗口已满=19` 与大文件跳过）**
   - `backend/internal/services/scan/business_chain_index.go`：支持通过环境变量 `AICR_BUSINESS_CHAIN_NAVIGATION_WINDOW`（范围 `32..256`，未设置时保持默认 `64` 以兼容既有基准哈希）扩容单条业务链 BFS 函数导航上限。
   - `.env.example` & `deploy/crmeb-scan-config.json`：调优 `MAX_FILE_SIZE_KB=512`、`AI_AGENT_MAX_SOURCE_MB=256`、`AICR_BUSINESS_CHAIN_NAVIGATION_WINDOW=128` 与业务链轮次/预算，并提供开箱即用的 CRMEB 扫描任务配置 JSON（含 `business_invariants` 与 `exclude_patterns`）。

## 2. 本地验证与重新扫描步骤

```bash
# 1. 运行后端单元回归测试
cd backend
go test ./internal/services/ai ./internal/services/scan -count=1

# 2. 同步 .env 新增配置项并重新构建启动后端服务
# （建议合并 .env.example 中的 MAX_FILE_SIZE_KB=512 及 AICR_BUSINESS_CHAIN_* 参数）
docker compose up -d --build backend

# 3. 创建扫描任务时传入 deploy/crmeb-scan-config.json 中的配置项重新扫描对比
```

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
