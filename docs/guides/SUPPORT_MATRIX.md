# 语言与框架支持矩阵

模型会通读所有语言的源码。下表列的是模型之外的确定性能力：入口识别决定一个 HTTP/RPC/MQ 入口能否连同被调函数打包成一个审计单元；安全模型（source/sink/净化函数）驱动候选生成与链路证明；函数边界决定证据片段与链路证明能否精确到函数；调用解析决定跨函数补证。

缺少这些能力时扫描仍会运行，但按文件分片交给模型，检出率与链路证明都会变弱。扫描开始时会统计各语言的生产源码文件数，受限语言达到 5 个文件就写入扫描提示，并在任务检查点 `language_coverage` 中记录明细。代码中的定义见 `backend/internal/services/scan/language_support.go`。

## 语言

| 语言 | 入口识别 | 安全模型 | 函数边界 | 调用解析 | 等级 |
|---|---|---|---|---|---|
| Java / Kotlin | ✔ | ✔ | ✔ | 类型化（语义索引） | 完整 |
| PHP | ✔ | ✔ | ✔ | 类型化（语义索引） | 完整 |
| JavaScript / TypeScript / Vue | ✔ | ✔ | ✔ | 按名称 | 完整 |
| Python | ✔ | ✔ | ✔ | 按名称 | 完整 |
| Go | ✔ | ✔ | ✔ | 按名称 | 完整 |
| C# | ✔ | ✔ | ✔ | 按名称 | 完整 |
| C / C++ | ✔（`main`） | ✔（含内存安全类） | ✔ | 按名称 | 完整 |
| Rust | ✔ | ✔ | ✔ | 按名称 | 完整 |
| Ruby | ✔ | ✔ | ✔（`def … end` 关键字深度） | 按名称 | 完整 |
| Scala、Swift | — | — | — | — | 仅模型通读 |
| Objective-C、Dart、Lua、Perl、Elixir、Groovy、Solidity 等 | — | — | — | — | 不在矩阵内，仅模型通读 |

“按名称”的调用解析只在名称唯一或位于同一目录时才连接，不猜测有歧义的调用。

函数边界与函数定义来自同一个基于 token 的词法分析器（`repository_semantic_syntax.go`、`function_definitions.go`）：注释和字符串不会产生定义，多行签名、注解/特性、Go 多返回值、TypeScript 返回类型、箭头函数与对象方法都能识别；JavaScript/TypeScript 文件额外识别正则字面量（如 `/"/g`）和 `#private` 字段。Python 按缩进、Ruby 按 `def … end` 关键字深度确定边界。未采用 tree-sitter：它需要 cgo，而后端以 `CGO_ENABLED=0` 静态编译并经 garble 混淆。

## 入口识别

| 语言 | 框架 / 入口 |
|---|---|
| Java / Kotlin | Spring MVC（`@*Mapping`）、Spring WebFlux 函数式路由、JAX-RS、Servlet、Struts 1/2 Action、JSP 页面、gRPC（`StreamObserver`）、Dubbo（`@DubboService`）、Kafka/RabbitMQ/JMS/SQS/RocketMQ 监听、`@Scheduled` |
| JavaScript / TypeScript | Express / Koa Router / Fastify、NestJS、Next.js API 路由 |
| Python | Flask / FastAPI、Django URLconf、Django 类视图与 DRF APIView/ViewSet、DRF `@action`、Celery、gRPC Servicer |
| Go | net/http、Gin、Echo、Chi、Fiber、gRPC 服务实现 |
| PHP | Laravel（语义索引）、Symfony `#[Route]`/`@Route`、读取 `$_GET`/`$_POST` 的脚本 |
| C# | ASP.NET Core 特性路由、Minimal API、MVC Action |
| Ruby | Rails 控制器公开 Action、Sinatra |
| Rust | actix-web / Rocket 路由特性、axum `Router::route` |
| C / C++ | `main` |

## 安全模型中的漏洞类别

SQL/NoSQL 注入、命令注入、代码注入、SSRF、路径穿越、XSS、反序列化、XXE、开放重定向、LDAP/XPath 注入、模板注入、日志注入、响应拆分，以及 C/C++ 的无界内存复制（CWE-120）和非字面量格式串（CWE-134）。

项目可以在仓库中放置 `.aicr/security-models.yaml` 补充本项目的 source/sink/净化函数，格式同内置的 `backend/internal/services/scan/security_models/default.yaml`。

## 不覆盖的内容

- 二进制、字节码与混淆后的代码。
- 只能在运行时确定的路由（数据库配置的路由、反射注册）。
- C/C++ 的释放后使用、整数溢出等需要数据流与生命周期分析的内存问题：只能依赖模型判断，没有确定性证明。
