# 公司内部 SEC LLM 提供方

依据 `renew/接口文档.txt` 接入，提供方标识为 `sec_llm`，界面名称为“公司内部 LLM（SEC）”。修改部署版本 `renew`；流式开关字段由启动迁移自动添加，不自动切换当前提供方。

## 界面配置

重新构建后端和前端后，进入系统设置 → AI 引擎配置 → LLM 基础配置，选择“公司内部 LLM（SEC）”。支持现有全局、部门、个人配置作用域。

默认选择测试环境，可使用按钮切换生产环境，也可填写公司提供的 HTTPS 代理地址：

| 环境 | Base URL |
| --- | --- |
| 测试（默认） | `http://222.66.108.176/apigateway/SEDTAIGC/sec-llm-api/v1` |
| 生产 | `http://222.66.108.173/apigateway/SEDTAIGC/sec-llm-api/v1` |

填写文档中的不带 `/v1` 的网关根地址也可以；后端补齐一次 `/v1`，并保留 `/apigateway/SEDTAIGC/sec-llm-api` 路径。也兼容粘贴完整的 `/v1/chat/completions` 地址。拒绝带 URL 账号、查询参数或片段的地址，凭据只放在 API Key 字段。

API Key 为 32 位小写字母/数字，不含 `Bearer` 前缀。更换内部网关地址或从其他提供方切换过来时，须填写对应密钥，不能自动沿用旧服务密钥。测试连接拒绝携带密钥跟随 HTTP 重定向。

从内部提供方切回其他服务时，同样禁止自动沿用内部密钥，须显式填写目标服务密钥。

切换到无需密钥的 Ollama 则清空原内部密钥，不要求填写虚假密钥。

**文档给出的两个地址都是 HTTP。密钥及被扫描源码不会被传输加密。仅在公司批准的可信网络使用，或由公司提供 HTTPS 代理入口；系统不会擅自将 HTTP 改为可能不存在的 HTTPS 服务。**

## 模型和运行行为

内置对话模型建议来自提供的文档，保留精确大小写：

- `Qwen/Qwen3-235B-A22B`（默认）
- `DeepSeek-V3.1-Terminus`

支持手动填写其他获授权的对话模型。建议列表不是实时 `/v1/models` 查询结果，实际可用模型仍由内部网关授权决定。

实际扫描沿用现有的输入/输出预算、并发、阶段模型和重试控制，不默认禁用思考。请求走 `/v1/chat/completions`，使用 Bearer 认证。关闭流式时使用 JSON 响应和 `stream:false`，只取 `choices[0].message.content` 作为模型结果。HTTP 200 业务错误、空正文和仅思考响应不会误判为成功；`finish_reason=length` 保留截断标识。

在 AI 引擎设置中选择 SEC 后，可开启“流式响应（SSE）”，默认关闭以兼容旧配置。连接测试使用当前开关，保存后新扫描任务的 Scanner、Analyzer、Confirmer 使用相同模式。后台发送 `stream:true`，接收 SSE 并聚合完整正文后交给扫描解析器；不会将 reasoning_content 当作漏洞结果。流中断、无结束标记、非法 JSON 或业务错误会失败，不会把半截响应当作成功。输出截断仍交由现有截断恢复机制处理。

重新构建并启动后，现有 AutoMigrate 自动新增 `llm_configs.stream` 布尔字段。环境变量 `LLM_STREAM=true` 可设置无数据库配置时的默认值；已有作用域配置优先。修改不会切换正在执行任务的配置快照。

流式请求仍受 AICR 配置的单次请求总超时约束。它仅可能缓解网关的空闲读超时，不能绕过硬性总时限或模型首包过慢；网关必须实际透传 SSE、不能缓冲完整响应。连接测试通过仅代表短请求可用，不保证长时间扫描永不超时。

“测试连接”对文档中的混合推理模型 `Qwen/Qwen3-235B-A22B` 单独发送 `chat_template_kwargs.enable_thinking=false`，使用 1024 token 的健康检查上限和 30 秒超时。这样不会因原有 16 token 检查预算耗尽在思考中而得到假成功。此行为不影响真实扫描；实际推理仍按模型默认配置执行。

从其他提供方切换到内部网关时，界面清空旧的阶段模型覆盖项，留空后使用内部默认模型。个人/部门内部配置也不会继承其他全局提供方的密钥、网关和阶段模型名称。

## 生产实践建议（思考预算与明文 HTTP WAF 白名单）

1. **无私有思考限额字段名时配置验证初始输出预算为 32768**：当不知道网关支持的私有推理限额请求字段名（`AICR_LLM_REASONING_BUDGET_FIELD` 留空）时，建议在 `.env` 中配置 `AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS=32768`（`docker-compose.yml` 默认透传 `${AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS:-32768}`）。这会让 `analyzer`、`confirmer` 和 `business_chain_audit` 阶段直接从 `32768` 标准输出预算起步，消除 `Qwen/Qwen3-235B-A22B` 等推理模型在 16K 思考预算下思考耗尽被截断的问题；当预算低于 `32768` 发生纯思考截断时，恢复机制也会保持思考先升至 `32768`，仅在 `32768` 仍纯思考耗尽且未输出正文时才关闭思考回退。
2. **明文 HTTP 链路配置网关 WAF/IPS 请求体白名单**：在未接入公司 HTTPS 代理、仍使用上述明文 `http://` 网关地址时，发送给模型的被审源码中包含系统命令执行（如 `exec`、`bash`）或 SQL 语句字面量，极易触发中间网关 WAF/IPS 检测规则并在亚秒级发出 TCP RST 断开连接。请协调网关/安全运维为路径 `/apigateway/SEDTAIGC/sec-llm-api/` 配置 WAF/IPS 请求体白名单（或改用 HTTPS 入口）。若在同一明文 HTTP 请求上连续两次遭遇 3 秒内物理网络极速重置，后端在快速重试 1 次（2s）后将立即中止并提示 `gateway_content_reset`，避免无意义等待 60s/120s 网关退避。

## Embedding 与重排

文档中的 `bge-large-zh-v1.5` 可复用 AICR 现有兼容格式的 Embedding 服务。可点击“使用内部向量模型”，再在 Embedding 页签填写对应的 API Key 并测试。Base URL 使用上表相同的 `/v1` 地址，维度设为 `0`（不发送 dimensions 覆盖参数，使用模型固有维度）。切换已有向量服务地址时需要填写对应密钥。

不要把 `bge-large-zh-v1.5` 或 `bge-reranker-v2-m3` 填为扫描对话模型。`/v1/rerank` 是独立重排协议，本次添加 LLM 提供方没有将它接入 RAG 排序链，也没有用对话接口模拟重排。

## 环境变量配置示例

```dotenv
LLM_PROVIDER=sec_llm
LLM_MODEL=Qwen/Qwen3-235B-A22B
LLM_BASE_URL=http://222.66.108.176/apigateway/SEDTAIGC/sec-llm-api/v1
LLM_API_KEY=<通过部署密钥管理填写，不要提交仓库>
# 无私有思考限额字段名时，建议直接设为 32768 以消除 16K 思考截断
AICR_VERIFICATION_INITIAL_OUTPUT_TOKENS=32768
```

如需 RAG，另行配置 `EMBEDDING_MODEL=bge-large-zh-v1.5`、对应的 `EMBEDDING_BASE_URL` 和 `EMBEDDING_API_KEY`，`EMBEDDING_DIMENSIONS=0`。已有数据库配置优先级仍高于环境变量；不要在只修改环境变量后误以为个人/部门/全局配置已同时更改。

## 验证

2026-09-09 验证：后端全量测试、`go vet ./...`、前端生产构建通过；密钥切换保护的后续补充修改也通过相关包回归。

新增本地模拟 HTTP 回归覆盖：完整网关路径、认证头、模型 ID、默认思考行为、正文/思考分离、截断、seed 不支持时降级、错误和密钥脱敏、拒绝重定向、取消请求、配置隔离、连接测试、提供方列表和向量兼容协议。

```powershell
# renew/backend
go test ./internal/services/ai ./internal/handlers -run TestSECLLM -count=1
go test ./...
go vet ./...

# renew/frontend
npm run build
```

测试只使用本地模拟服务，未调用公司测试/生产接口，未上传源码，也未获取实际 API Key。部署后需要填写真实密钥完成连接测试，再新建一个小范围扫描验证端到端调用。
