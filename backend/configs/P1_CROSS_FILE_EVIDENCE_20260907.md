# P1：跨文件证据与分类复核

## 范围

仅修改部署版本 `renew/backend`。根目录旧版本、被审计应用、部署数据库均未修改；没有数据库结构迁移。本次不降低 LLM 输出长度、不放宽确认门禁、不删除历史候选。

本轮落地重点是 Java/Spring 和 PHP/Laravel 的跨文件证据基础及分类复核。它是声明/平衡语法 token 索引，不是完整 Java/PHP 编译器，也不是全程序污点求解器。分类检查由 Analyzer/Confirmer 根据真实代码执行，不能将提示词覆盖的类别数量当作实测召回率。

## 已实现

1. 每个扫描任务建立一次 Java/PHP/XML 共享索引，记录包/命名空间、导入别名、类、接口、方法边界、参数、字段、局部赋值、返回表达式和调用。输入沿用 P0 安全读取器，不按前 500 个文件路径截断。并行候选读取同一只读索引。
2. 使用接收者类型、方法签名、实参数量、已知基础类型解析调用，补充接口实现、继承、返回值接收、构造器注入与 PHP `app(Class::class)->execute`。参数按位置记录，不把同名变量当作自动传播证明。多实现/无法解析的重载保留歧义，不随意选择同名方法；后续赋值不会倒推覆盖先前调用的接收者类型。
3. Java 补充 Controller/Service/DAO 调用证据、Spring 路由及类/方法授权注解、安全过滤链配置。MyBatis 按 namespace + statement ID 连接接口和 XML，补充 `<include>` 引用，区别 `${}` 结构拼接与 `#{}` 值绑定。注册或声明本身不证明运行时已生效。
4. Laravel 补充显式 Controller 路由、词法外层路由组、middleware 排除、别名及实现、显式/约定 Policy、`Gate::policy/define/before` 注册、模型 scope/fillable/guarded、授权调用、控制绕过和 Job 派发/处理函数。附带实际代码和适用条件，不把登录认证、Policy 存在或 scope 声明当成对象授权已成立。
5. 修正 Code-SAG 的 Java/PHP 方法作用域关联，防止同文件相邻方法的授权/净化语句串入当前方法；以接收者和签名关系代替这两种语言的全仓库同名方法猜测。MyBatis 语句单独隔离。注释、字符串、heredoc 不创造方法符号，闭包/匿名类无法解析时不当作外层直接执行，并记录缺口。
6. 新增源码拥有的 `repository_evidence`，包含原始路径/行号、方法引用、实参到形参映射、局部字段/返回表达式及框架上下文。在 Analyzer 和 Confirmer 入口准备，因此初始候选、Scanner 新流式候选、恢复任务均走相同通道。模型不能注入或覆盖本地证据；验证更新保留原始包，落入 `FindingMetadata.repository_semantics`。
7. 修复旧自定义 Analyzer/Confirmer 模板没有证据占位符时漏传输入的问题。按原有上下文预算压缩提示词副本，保持共享原始证据不变。超长方法优先保留候选/调用所在行附近，不只保留文件头；行号同步修正。所有窗口/截断均标记 `complete=false` 和具体原因。
8. 增加分类检查约束：SQL/NoSQL/LDAP/表达式/命令注入、XSS/模板及存储到输出、SSRF/路径/上传、对象授权/批量赋值、支付/状态/并发、固有密码学/密钥/会话配置、依赖版本及使用条件。它们复用证据包进行不同检查，不新增七次独立模型调用，也不把静态调用关系当作漏洞证明。
9. 精确判定缓存版本更新为 `aicr-exact-verdict-v3-java-php-semantics`，新扫描不直接套用旧证据规则下的精确判定缓存。恢复任务仍保留已有检查点判定；完整比较应新建扫描任务。

## 可观测性和边界

检查点事件：`repository_semantic_index`。关键字段：`coverage`、`coverage_complete`（源码读取）、`binding_pass_complete`（关系遍历是否跑完）、`classes`、`methods`、`resolved_calls`、`ambiguous_calls`、`unresolved_or_external_calls`、`framework_bindings`、`parse_gap_count`、`parse_gap_samples`。完成读取不表示所有关系均可静态解析。

单候选证据包：最多 3 跳、16 个方法、36 个引用、64 个调用映射和 64 个局部表达式事实。达到窗口限制会标明具体缺口，不缩小全仓库源码扫描范围。完整证据用于保存，压缩只作用于发往 LLM 的副本；这些是输入安全边界，不是降低模型输出上限。

解析边界：反射/动态 DI、复杂泛型及重载、动态 PHP 类型、闭包/匿名类、部分路由 DSL、复杂别名/分支合流以及跨存储对象身份不能保证解析。`value_transfers` 不是 SSA，也不证明分支可达、对象相同或字段带污点。XSS 写入→读取→渲染和业务原子性有分类检查要求，但本轮没有实现全数据库字段污点求解或运行时事务验证。未知关系不等于安全，完整静态关系也不等于可利用。

P2 的自动缺口补证循环、定向二扫和动态验证不在本次范围，不能把 P1 当成 P2 已完成。

## 回归与验收

在 `renew/backend` 执行：

```powershell
go test ./...
go vet ./...
go test ./internal/services/ai ./internal/services/scan -run 'TestRepository' -count=1
go test ./internal/services/scan -run '^$' -bench '^BenchmarkRepositorySemanticEvidence$' -benchtime=1000x
```

新增回归包括接口/实现/DAO 参数交换、同名类排除、重载歧义、继承及返回值、先后赋值、局部字段表达式、Laravel 路由/Policy/Gate/Job、MyBatis include 与安全相邻语句隔离、原始行号、heredoc/闭包、取消/完整性、证据元数据、并发只读、旧模板、真实 Analyzer/Confirmer 入口和流式流水线证据传递、超长证据及命中行保留。

2026-09-07 本机验证：后端 `go test ./...`、`go vet ./...` 均通过；新增 18 个 `TestRepository*` 测试函数的定向回归通过。使用本地替身 LLM 验证请求和流水线，不访问真实模型供应商。

微基准使用 200 个合成 Java 文件，索引在计时前建立；本机 1000 次证据提取约 4.94 微秒/次、1240 B/次、16 次分配。这仅验证简单证据读取开销，不包括建索引、深调用链、网络或 LLM，也不能外推 Monica 的扫描时长。

部署时重新构建后端，使用相同源码版本新建 JavaSecurity-main 和 monica-main 扫描任务。检查新事件存在，逐条抽查 Java 的入口→SQL 执行链、Laravel 的主体→对象→授权/Job 链及已知安全对照；比较 P0 的候选召回、确认召回、已知负例和待复核原因，而非只看总发现数。

当前工作区没有这两个完整源码目录，本次回归不等于已完成真实模型端到端重扫，暂不能承诺检出率提升比例或待复核降幅。

## 框架语义参考

- [Spring 方法安全](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)：复核注解启用和调用方式，不只看注解存在。
- [MyBatis XML 映射](https://mybatis.org/mybatis-3/sqlmap-xml.html)：使用命名空间、语句和参数绑定上下文。
- [Laravel 授权](https://laravel.com/framework/docs/12.x/authorization)：区分注册、认证、具体操作的授权调用。
- [Laravel 路由](https://laravel.com/framework/docs/12.x/routing)：保留路由组及中间件上下文。参考版本不代替目标项目自身版本和部署配置。
