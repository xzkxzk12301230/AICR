# LLM 输出预算与 SSE 稳定性（2026-11-16）

依据：7 次生产扫描日志中 4488 次 LLM 失败里 4425 次为 `errEmptyCompletionTruncated`
（finish_reason=length、content 为空、reasoning_tokens 等于 max output）；恢复逻辑反复把预算升到
32K/49K，thinking_disabled_fallback 只触发 25 次。另有 22 次 SSE 读取中断（连接挂起 3-5 分钟），只有 10 次被重试。

改动：

- `ai/completion_recovery.go`：scanner/analyzer/confirmer/business_chain_audit 阶段在 SEC 路由上
  出现"推理耗尽预算、无正文"（观察到推理文本或 usage 中 reasoning_tokens>0）时，第一步恢复改为
  同一预算、关闭思考重发（事件 `thinking_disabled_first`），不再先升到 32K/49K。关闭思考后答案已开始但仍被截断，
  才继续升预算（保持关闭思考）；路由拒绝或忽略该开关时记入路由限制，回到原有升预算路径。
  这种首轮耗尽不再计入阶段起始预算学习。其他阶段行为不变。策略版本 `sec-completion-recovery-v12-thinking-off-first`。
- `ai/reasoning_budget.go`：可选推理上限字段 `AICR_LLM_REASONING_BUDGET_FIELD`（默认不发送），
  值为 max_tokens 的 `AICR_LLM_REASONING_BUDGET_PERCENT`%（默认 65）。不同网关字段不统一，故不猜测默认字段。
- `ai/llm_transport.go`：LLM 请求使用独立 Transport（不改进程默认），TCP keepalive 30s 空闲后每 10s 探测 3 次；
  SSE 回复超过 `AICR_LLM_SSE_IDLE_TIMEOUT_SECONDS`（默认 120，0 关闭）无数据即中止本次尝试并作为瞬时错误重试。
- `ai/token_budget.go`：SSE 读取中断、`connection timed out`、read timeout 与空闲超时归为瞬时错误（调用方取消/超时除外）。
