# 1016-1104 导出分析：检索审计发现的缺陷与自检报告的修正

分析日期：2026-10-16。导出包：`scan-tasks-since-1016-1104`，包含 idurar `28e7f6d8`（4h11m）和 java `efb85462`（52m）。这是第一次带扫描自检报告和检索不变式审计的扫描（PR #15）。

## 上一轮修复的效果

| 项目 | idurar 1015-0949 | idurar 1016-1104 | java 1015-0949 | java 1016-1104 |
| --- | ---: | ---: | ---: | ---: |
| `object_authorization` 确认/驳回/待复核 | 3/5/12 | 3/16/0 | 0/0/0 | 0/2/0 |
| `business_rule` 待复核 | 19 | 7 | 0 | 0 |
| 补证未完成 | 6 | 7 | 1 | 0 |
| 业务链未完成 | 4/115 | 6/115 | 0/37 | 0/37 |
| 业务链调用 | 542 | 491 | 44 | 43 |
| 总耗时（分钟） | 477 | 251 | 92 | 52 |

- `business_rule` 不再用于越权判断：上一轮 12 条待复核的 IDOR 全部回到驳回，理由与 1014 相同。
- 耗时减半主要是因为本次没有其他大项目同时排队。

## 自检报告本身的问题

### 没有对比对象

两份报告都显示“同项目没有可对比的上一次扫描”。原因是扫描前一分钟（11:03:47）执行了“清理分析数据”，它对扫描任务、发现、事件和检查点只设置 `deleted_at`，记录仍在数据库中；上一次扫描的查询使用默认作用域，看不到它们。

修复（`scan/scan_health_store.go`）：上一次扫描按“包括已清理”查找；读取已清理扫描的发现、检查点和事件时，只取它完成之后才被隐藏的记录（扫描中途被重启替换的发现不算）。报告注明该扫描已被清理。

### 与 0 比较的突增提醒

没有上一次扫描时，报告仍给出“`business_rule`：7 个（上次 0 个）”“重复检索 68 个（上次 0 个）”的突增提醒。修复：突增类提醒只在有上一次扫描时给出；Markdown 的“上次”列显示 `-`。

### 违例计数受检查点顺序影响

java 导出中“合计”检查点排在示例之前，报告把 2 个示例加在合计 2 上，显示为 4。修复：合计在所有示例之后应用。

## 检索审计发现的问题

idurar 记录了 35 次违例（`declaration_not_delivered` 34、`path_not_resolved` 1），java 2 次。逐条核对后，真正的主机缺陷有 4 类，其余是检查规则本身的误报。

### 缺陷 1：对象字面量方法不被当作声明（idurar，3 次）

`frontend/src/request/request.js` 导出一个对象，其中 `delete: async ({ entity, id }) => {...}`。检索器只认 `function`、`const` 等声明形式，于是告诉模型“symbol 不是可解析的声明名”，并报 `local_lookup_unresolved`；模型连续请求了三次。

修复（`scan/repository_evidence_javascript.go`）：识别对象字面量中的方法和箭头函数成员（`name: async (...) =>`、`name: function`、`name(...) {`），作为声明返回其完整源码。

### 缺陷 2：缺少上层目录的请求路径（idurar，1 次）

审计请求 `frontend/src/auth/index.js`，真实文件是 `idurar-erp-crm-master/frontend/src/auth/index.js`，检索报告“不在扫描清单中”。

修复（`scan/repository_evidence_lookup.go`）：请求路径不在清单中、但作为路径后缀唯一对应一个扫描文件时，补全为该文件，并在说明中告知。别名路径（`@/`、`~/`）和含 `..` 的路径不在此列，仍按原有规则解析。

### 缺陷 3：Java 隐式构造方法与空括号（java，2 次）

模型请求 `de.dominikschadow.javasecurity.symmetric.AES#AES()`。AES 没有显式构造方法，类源码已经返回，却仍报 `local_lookup_unresolved`。同一机制还会把 `X#configureGlobal()` 当作“无参重载”，即使该类只有一个 `configureGlobal(AuthenticationManagerBuilder)`，方法源码已返回仍报未解析。

修复（`scan/repository_request_symbols.go`）：
- 类中没有任何构造方法时，`类#类名()` 返回该类源码，并说明使用隐式无参构造方法；
- 空括号且没有无参重载时，如果该类只有一个同名方法，按方法名定位；有多个重载时仍报未解析。

### 缺陷 4：分析器重试覆盖了补证记录（idurar，3 个候选）

补证结束原因中新出现 3 个 `request_budget_exhausted`，都是“1 轮”。实际过程（以 `helpers.js:24` 为例）：

1. 分析器批量验证中，该候选补证 6 轮，结束原因 `round_limit`，用完了它在分析阶段的调用额度；
2. 结论仍是待复核，`retryIncompleteBatchFindings` 对它做单条重试；
3. 重试中的补证第 1 轮就无法预留调用，记为 `request_budget_exhausted`，覆盖了前面 6 轮的记录。

修复（`ai/evidence_recovery.go`）：第 1 轮无法预留、且该候选在同一阶段已有未完成的补证记录时，保留那次记录（及其结束原因）。没有先前记录的候选仍如实报告额度用尽。

### 检查规则的误报

第一版不变式按“标识符的声明行是否返回”判断所有请求，导致以下误报，已调整（`scan/lookup_invariants.go`）。idurar 的 34 次中保存了 25 个示例，分布如下：

| 情形 | idurar 示例 | java | 现在的判断 |
| --- | ---: | ---: | --- |
| 按行区间请求（如 `remove` 第 1-5 行），`symbol` 只是标签 | 12 | 0 | 新增 `requested_lines_not_delivered`：检查这些行是否返回 |
| 按单行请求（如 `PreviewCard` 第 140 行、`app.js` 第 42 行） | 4 | 1 | 同上，检查该行 |
| `isValidAuthToken` 在使用文件第 1 行是 `require` 导入 | 6 | 0 | 导入绑定不算声明 |
| 缺陷 1 的 `delete` | 3 | 0 | 真实缺陷，已修复 |
| 缺陷 3 的 `AES#AES()` | 0 | 1 | 真实缺陷，已修复 |

核对缺陷 3 时还发现：`类#成员` 带猜测的行号时，检索器按成员身份返回声明，检查规则却按行号判断。现在 `类#成员`（不带行区间）按成员身份判断。

1014 java 的 `WebSecurityConfig` 类头案例现在报为 `requested_lines_not_delivered`（请求第 1-8 行，只返回了方法）。

## 不是主机缺陷的问题

- **报价和订单控制器**（业务链 3 条、候选 2 个）：模型多次请求 `quoteController/index.js`、`orderController/index.js`、`models/Quote.js`。上传源码中没有这些文件，主机每次都明确说明“上传的源码中不存在该文件”并给出最接近的真实文件；从已返回的 `appControllers/index.js` 可见，没有自定义控制器的实体使用通用 CRUD 控制器。这是模型的判断问题。曾考虑把“重复请求已确认不存在的文件”归为 `source_not_in_scan`，但这会把“模型猜测了不存在的文件”标成“源码缺失”，与 H2 控制台的历史案例相同，所以没有采用。
- **`helpers.js:24`（CWE-22）**：主机明确回答两份模板中都没有 `image(`，全仓库除声明文件外没有引用 `image`。模型仍逐页读取完整模板直到轮次上限。`image()` 实际上没有调用方。
- **`setup.js:49`**：模型请求的 `routes/coreRoutes/coreSetup.js` 不存在；`setup` 没有任何路由挂载。

## 回归语料

新增 3 个回放用例（`internal/services/scan/testdata/lookupreplay/`）：`js-object-literal-method`、`root-less-request-path`、`java-implicit-constructor`。语料测试新增 `must_not_missing`、`must_not_feedback` 条件；每个用例都确认过撤销对应修复后会失败。

检索策略标签更新为 `...-absent-dirs-object-members-rooted-paths-implicit-ctor-20261016`。
