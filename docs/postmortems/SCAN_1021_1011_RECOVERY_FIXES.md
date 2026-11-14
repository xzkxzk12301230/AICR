# 1021 扫描日志：五项恢复流程修复

实施日期：2026-10-22。依据 `scan-tasks-since-1021-1011`，实现位置为后端 AI 审计和本地源码检索服务。

## 1. 统一证据类型

`finding_evidence_contract.go` 统一选择提示词、角色要求、验证和修复使用的证据契约。明确的 CWE 优先于扫描器来源、标签和中文描述：

- CWE-798 使用 intrinsic，避免被“敏感信息泄露”描述改成必须证明 source/sink 的泄露类型。
- CWE-943 使用 taint，不再因为 `logic_semantic` 来源而要求 entry/object/effect。
- CWE-532 保留 disclosure，仍须证明敏感值和实际输出方；不要求攻击者控制本来由服务器持有的秘密。
- 质量缺陷、已识别的 H2 配置和无明确 CWE 的旧候选保留兼容分支。

契约选择只决定证明义务，不直接确认漏洞；占位符、示例密钥和未证明的执行路径仍不能作为确认依据。

## 2. 首次验证也使用证据 ID

Analyzer 单条、批量、旧版补充验证，以及 Confirmer 首次提示均支持 host `evidence_id` 和零基 `evidence_offset`。模型可以选择源码位置，宿主还原路径、原始行号和原文。

只有在预算压缩后仍与原始引用完全一致的片段才获得可用 ID。冲突坐标、伪造 ID、越界偏移和截断源码继续失败。角色、数据流和防御证明仍需独立验证；一个有效 ID 不是漏洞证据的充分条件。

## 3. 结构化发现真实检索目标

新增请求类型：

| 类型 | 查询内容 | 返回结果 |
| --- | --- | --- |
| `search_files` | 实际目录内的文件名或路径片段 | 真实文件目标 |
| `search_declarations` | 函数、方法、类或变量声明名称 | 声明路径及原始区间 |
| `search_schema` | 表名，也兼容 `create_*_table` 标签 | SQL/Laravel 表声明位置 |
| `callers` | 已知声明标识 | 已有调用/引用检索器提供的源码 |

前三类返回导航清单，随后使用 `source` 和真实坐标读取。清单不是安全结论，也不是完整源文件；单次上限 24 个目标，超出明确标记 `inventory_partial`。缺失路径会附带最近已扫描目录中的最多 8 个实际候选，不会把原请求标记成成功；重复失败可复用负缓存。

这些查询只遍历用户选定的源码。未索引语言、动态注册、外部依赖或运行时数据库结构仍可能需要进一步证据。

## 4. 分离恢复动作并保守复用已审计结果

候选恢复轨迹新增 `repair_kind`：

- `source_retrieval`：确实缺少源码，执行检索。
- `output_repair`：原文已经提供，仅修正引用或必要字段，不再次检索同一源码。
- `conclusion_reassessment`：确认结论与有效防御冲突，重新评估。

字段修复最多两次，第二次必须出现不同的验证错误；相同错误不循环。新目标、宿主分页续传、原有模型调用额度和严格确认校验继续保留。旧调用方仅提供函数正文时保留兼容路径，但不会把生成的正文升级成可信仓库引用。

业务链增量恢复按宿主提供的声明和调用依赖处理。相同源码可复用有效结论；新增源码只有位于独立、已解析完整的函数组件时才可能复用原有的有界观察。所有之前提供过的函数源码都算作依赖上下文，不能仅靠少量引用推断模型没有依赖其他源码。存在未知调用、启发式声明、跨文件配置、源码丢失、旧 ID 失效或依赖相交时，仍重新评估；候选发现不因新增源码而直接复用为已确认漏洞。

策略版本更新为 `business-chain-v10-typed-evidence-scoped-repair`、`evidence-recovery-v16-separated-repair` 和 `blind-source-contract-v4-unified-evidence`。旧业务链策略的检查点不能直接复用为本次策略的完成结论。

## 5. 真实记录回放和明确错误代码

`testdata/scan1021/failures.json` 包含：

- 24 个真实未完成业务链任务：Java 1 个、idurar 11 个、jshERP 12 个。
- 3 个真实候选：JSP XSS、NoSQL 注入、硬编码凭据。凭据候选仅保存分类字段，不复制 `.env` 内容。
- 业务链原始源码包、模型决定、检索请求、历史结果、调用预算、任务/检查点标识及选取载荷摘要。

构建脚本按确定顺序选择日志记录，排除配置源码包和带凭据字面量赋值的源码包，不通过替换原文来伪造可回放证据：

```text
python scripts/build_scan_1021_replay.py scan-tasks-since-1021-1011 backend/internal/services/ai/testdata/scan1021/failures.json
cd backend
go test ./internal/services/ai ./internal/services/scan -run TestScan1021 -count=1
go test ./... -count=1
```

设置 `AICR_SCAN1021_REPLAY_REPORT` 为报告文件路径，可输出机器可读回放指标。已生成的报告见同目录 `SCAN_1021_REPLAY_RESULTS.json`。

回放验证原文引用还原、原始决定的契约、错误分类和未完成状态的保护；另有集成测试验证首次 Analyzer/Confirmer ID 引用、目录/声明/表结构查询、字段修复不重复检索以及增量失效边界。旧测试中“字段修复必须再次检索”的断言调整为一次检索加一次输出修复。

失败分类现在只读取冒号之前的错误代码，不读取方法名、路径或说明文本。`cancelSerialNumber` 不再导致 interrupted；真正的 `stage_interrupted` 仍保持单独分类。`AuditFailure.code` 保存匹配到的原始错误代码，便于区分暂停、预算、检索和输出失败。

## 验证范围

完整后端 `go test ./... -count=1` 已通过，运行环境为 Windows、Go 1.27.0。真实业务链样本中有 380 个非空源码引用完成 ID 还原检查。回放不调用外部模型。

历史样本的 77 次 provider 调用和 1,990,598 个 reserved tokens 是旧执行记录；reserved tokens 是预算预留上界，不是实际账单。离线回放耗时不代表在线扫描耗时，旧决定通过源码契约也不代表其所有检索请求已经闭合。报告将在线闭合率和误报率保留为空，需要新扫描和人工标注才能比较。此次修改未部署，也没有替用户启动新的在线扫描。
