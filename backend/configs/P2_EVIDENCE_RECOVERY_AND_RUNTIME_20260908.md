# P2：定向补证、风险二次复核与隔离业务对照测试

## 范围和当前状态

代码位于部署版本 `renew/backend` 和 `renew/frontend`，不修改根目录旧版本、被审计应用、历史扫描记录或数据库结构。需要重新构建后端和前端。

本轮实现了 P2 的代码路径、回归和操作入口。自动补证在新 Agent 扫描中启用；隔离动态测试默认关闭，必须由操作者明确选择并固定测试配置。没有执行真实 LLM 的 JavaSecurity-main/Monica 全量重扫；本机没有可用 Docker 命令，不能把下面的单元/集成回归表述为真实应用已完成动态验证，也不能据此给出检出率或耗时改善比例。

## 1. 统一的定向补证

- Analyzer 单候选、Analyzer 批量、独立 Confirmer 使用同一补证流程。旧自定义提示词也附加不可省略的结构化补证约束。
- 模型通过 `evidence_requests` 指定 `kind`、准确符号、仓库相对路径和原始行号。支持源码、Service、Mapper、Policy、全局授权配置、模型 scope、数据库约束等本地材料；不接收 shell 命令，也不扩展用户选择的扫描路径。
- 复用 P1 的任务级只读索引，对其他已选择源码/配置使用任务内读取缓存。已向模型传过某文件的第一个分片，不再意味着该文件后续方法不能补充；纯符号查询不会被错误解释成路径 `.`。
- 每个验证入口最多两轮，只有实际发送窗口中出现新的源码证据才继续调用模型。比较的是发往模型的压缩副本，而非尚未发出的完整索引。新证据优先放入输入窗口，同时保留前轮上下文；超长引用显式标记不完整。
- 每轮重新判断外部可控性、变量连通性、危险调用和防护有效性，不把前一轮的正面结论自动填入新一轮的 `unknown`。
- 保留候选 ID、路径和原始源码证据的所有权；批量乱序返回通过 ID 对应，不允许补证模型添加、拆分或迁移漏洞。

### 成本与风险调度

每个扫描任务共享 64 次额外补证的**逻辑请求**预算，其中 16 次预留给高危/严重候选。普通候选不能抢占这部分预算；高风险候选也可使用普通预算。已有供应商瞬时重试策略仍适用，因此逻辑请求数不等于底层 HTTP 尝试次数。

对需要复核的候选补齐具体缺口；对高风险候选因证据未知而被排除、或没有足够依据却被确认的情况，执行定向第二遍验证。有明确防护有效/不可达反证的不重复扫描。它是已发现候选的定向补证，并不是对每个文件再运行一次全量 LLM 扫描，也不是保证发现所有尚未产生候选的漏洞。原有主扫描范围、LLM 最大输出长度和确认标准没有因此缩减。

补证达到次数/输入/任务预算上限、源文件查找失败、模型错误或输出无效时，保留 `evidence_closure_incomplete:<reason>` 和源码拥有的阻塞记录。最终门禁不能把这些情况当成“已证明无漏洞”；候选归为需要重跑的自动阶段问题，不推给安全人员直接判漏洞。停止补证本身不创建自动重试任务；需要重跑受影响阶段或新建扫描。

查到方法声明、Policy 注册或 XML 文件，不等于证明该路径被实际调用、防护生效或漏洞可利用。动态 DI、反射、复杂重载、外部服务、部署配置仍可能需要额外材料。

## 2. 隔离业务对照测试

扫描中心新增“隔离测试（需显式选择配置）”，配置项为：

```json
{
  "logic_dynamic_validation": "isolated",
  "logic_test_profiles": [
    {"path": ".aicr-tests/owner-check.json", "sha256": "该配置文件实际字节的64位SHA256"}
  ]
}
```

其他模式为 `off`（默认）和 `plan`（记录准备要求，不执行）。不会自动发现并运行仓库里未被操作者选定的测试脚本，也不会执行模型返回的补证命令。

测试夹具必须是操作者审核的、针对候选实际入口的非生产测试。操作者负责将测试请求映射到该候选的真实业务功能，提供相互独立的账号/对象和可重建测试状态；源文件哈希只能证明版本绑定，不等于运行时行覆盖证明。不能把一个与目标功能无关的演示服务当成应用测试。

### 配置格式示例（仅为格式，不可直接用于 Monica）

```json
{
  "version": 1,
  "source_file": "app/Controller.php",
  "source_sha256": "目标源码实际字节的64位SHA256",
  "cwe": "CWE-639",
  "line": 10,
  "port": 18080,
  "reset": ["php", ".aicr-tests/reset-fixtures.php"],
  "start": ["php", "-S", "127.0.0.1:18080", ".aicr-tests/router.php"],
  "actors": {
    "owner": {"Authorization": "Bearer disposable-test-owner"},
    "outsider": {"Authorization": "Bearer disposable-test-outsider"}
  },
  "scenarios": [{
    "id": "他人对象不能被读取",
    "kind": "authorization",
    "control": [
      {"method": "GET", "path": "/objects/1", "actor": "owner"},
      {"method": "GET", "path": "/me", "actor": "owner"}
    ],
    "probe": [
      {"method": "GET", "path": "/objects/1", "actor": "outsider"},
      {"method": "GET", "path": "/me", "actor": "outsider"}
    ],
    "control_assertions": [
      {"response": 0, "field": "status", "equals": 200},
      {"response": 1, "field": "json.id", "equals": 1}
    ],
    "preconditions": [
      {"response": 1, "field": "status", "equals": 200},
      {"response": 1, "field": "json.id", "equals": 2}
    ],
    "invariants": [{"response": 0, "field": "status", "equals": 403}]
  }]
}
```

`response` 为分支内从 0 开始的响应下标，`field` 支持 `status` 和 `json.<字段路径>`，`equals` 进行类型和值比较。实际安全接口可能返回 404 而非 403，必须按应用契约编写断言，不能照抄示例。身份、对象归属、业务初始状态也必须用真实前提/正常对照检验，不能仅靠“账号名字不同”判断越权。

支持四类场景：

- `authorization`：不同 A/B 测试凭据访问同一对象，并检查主体/对象前提。
- `sequence`：正常步骤与省略/变更顺序的探测步骤不同，检查最终业务状态。
- `replay`：探测步骤使用 `repeat: 2..8`，之后读取订单/账本等状态，检查幂等性。
- `concurrency`：探测步骤使用 `parallel: 2..8` 同步发起请求，完成后读取状态，检查余额、次数或库存等不变量。仅并发请求返回 200 不足以证明竞态漏洞。

所有依赖必须提前包含在沙箱镜像或只读挂载源码中；测试数据库需能在一次性本地环境重建，例如测试 SQLite。不会联网下载依赖，也不能连接生产数据库或外部服务。不具备这些条件时，保留“隔离测试未完成”，不要打开网络绕过隔离。

### 执行与判定边界

- 固定 Python 标准库执行器发起 loopback HTTP 请求，不跟随重定向，拒绝服务端错误和缺失断言字段；应用 stdout/stderr 不作为验证证明。正常分支和探测分支使用独立临时源码副本和新启动进程。
- 强制 Docker `network=none`、非 root、只读根文件系统/源码、丢弃 capabilities、禁止提权、1 GiB 内存、2 CPU、128 PID；应用在临时目录写入。保护执行器进程，禁止同 UID 应用通过 `/proc` 访问执行器内存或输出管道。
- 单任务最多 8 份显式配置，每份最多 4 个场景，每分支最多 12 步/64 个实际请求，单请求响应最多 1 MiB；每份容器执行上限 240 秒，仍经过共享沙箱执行并发限制。
- 配置 SHA256、目标源码 SHA256、候选路径/行范围/CWE 必须匹配；容器内再次校验源码哈希，结果还必须匹配本次执行随机标识、场景 ID 和响应数量。配置或源码变化必须重新审核并固定指纹。
- 只有固定执行器成功完成，正常对照和利用前提均通过，并观察到业务不变量不满足，才提供动态证明。门禁接受这条证明路径，不伪造静态污点链。
- 超时、启动失败、网络失败、对照失败、没有观察到违规等不能确认漏洞，也不能自动排除原候选。与已有明确排除结论冲突时保留原结论并记录冲突，不静默复活误报。
- 老式模型生成 PoC 即使打印 `AICR_PROOF={"vulnerable":true}` 也不再触发自动确认。普通 PoC 输出仍可作为待审查观察记录，但不能冒充可信对照测试。
- 超时/取消会按本次唯一容器名回收容器，避免只结束 Docker 客户端而留下后台应用进程。

## 3. 可观测性

- 检查点 `evidence_recovery`：候选 ID、路径、阶段、模式、每轮请求、新增引用数、未满足缺口、停止原因和阻塞状态。
- 持久化 `FindingMetadata.evidence_recovery`，以及 `EvidenceJSON.logic_validation_plan` / `dynamic_validation`；这些数据不会由模型覆盖。
- 检查点 `logic_scenario`：配置未就绪/无匹配候选/开始/实际场景观察。只保存结果和断言序号，不保存测试凭据、完整响应体或业务敏感值。
- 漏洞详情显示补证轮次、停止原因、正常对照、利用前提、响应计数、未满足的不变量序号和配置指纹。自动补证阻塞不再统一显示成“请人工判断”。
- 精确判定缓存版本更新为 `aicr-exact-verdict-v4-bounded-evidence-recovery`。比较效果应新建扫描，而非仅恢复旧任务；旧数据不会批量改写或删除。

## 回归与部署验收

2026-09-08 本机结果：后端 `go test ./...`、`go vet ./...` 及前端 `npm run build` 均通过。未使用真实模型，也未运行真实应用的 Docker 场景。

```powershell
# renew/backend
go test ./...
go vet ./...
go test ./internal/services/ai ./internal/services/scan ./internal/services/sandbox -run 'TestEvidenceRecovery|TestEvidenceLookup|TestPinnedLogic|TestIsolatedLogic|TestLogicScenario' -count=1

# renew/frontend
npm run build
```

新增回归覆盖两轮 Service→Mapper 补证、旧上下文保留、重复证据停止、原始证据不可变、单条/批量/独立复核入口、候选乱序、未知结论不继承正面事实、任务并发预算、高风险预留预算、第三轮未查缺口、文件后部方法、路径越界、配置/源码指纹、伪造/失败/过期动态输出、最终门禁和 Python 对照/重放/并发断言逻辑。LLM 使用本地替身；Python HTTP 步骤通过 mock 验证，不启动真实应用。

部署后先保持动态模式关闭，以相同源码和模型配置各新建 JavaSecurity-main、Monica 扫描，核对已知正/负例及新增补证记录；比较候选召回、最终确认召回、错误排除、机器重跑原因和额外请求耗时。再为已知业务候选准备少量审核过的正/负动态测试夹具，确认镜像依赖和隔离运行正常后逐步启用。不能以“待复核减少”单独证明优化成功。
