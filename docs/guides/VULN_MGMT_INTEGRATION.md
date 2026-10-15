# 漏洞管理系统对接手册

本文说明外部漏洞管理系统如何无人值守地对接 AICR：发现新扫描、可靠收到扫描结束通知、增量同步发现及其状态变化、用稳定标识判断复现和修复。接口细节见 [`docs/api/cicd-openapi.yaml`](../api/cicd-openapi.yaml)，改造记录见 [`changes/VULN_MGMT_INTEGRATION_20261015.md`](../changes/VULN_MGMT_INTEGRATION_20261015.md)。

所有接口都在 `/api/v1/cicd` 下，用请求头 `X-AICR-Token` 鉴权。

## 1. 创建专用令牌

在「成员管理 → API Token」创建令牌，勾选五项权限：`scan:trigger`、`scan:read`、`scan:list`、`finding:read`、`callback:manage`。如只对接部分项目，在「项目范围」里选择这些项目；留空表示令牌所属用户可访问的全部项目。

- 只读用途（只拉数据、不管理回调）只勾 `scan:read`、`finding:read`、`scan:list`；这样的令牌调用回调管理接口会得到 403。
- 轮换：在令牌列表点「轮换」，新令牌继承权限、项目范围和已登记的回调，旧令牌在宽限期（默认 7 天）内仍可使用。接口为 `POST /api/v1/api-tokens/{id}/rotate`（网页登录态）。
- 每次调用写入审计日志（「审计日志」里资源为 `api_token`），日志只记录令牌 ID 和前缀。
- 限流：每个令牌每分钟默认 300 次（`CICD_RATE_LIMIT_PER_MINUTE`），超限返回 429 和 `Retry-After`。

## 2. 登记一次全局回调

```bash
curl -X POST "$AICR/api/v1/cicd/callbacks" -H "X-AICR-Token: $TOKEN" -H 'Content-Type: application/json' -d '{
  "name": "漏洞管理系统",
  "scope": "token",
  "url": "http://10.0.0.20:8080/hooks/aicr",
  "token": "<回调令牌>",
  "events": ["scan.completed", "scan.failed", "scan.cancelled"],
  "enabled": true
}'
```

响应里的 `secret` 只出现这一次，用于校验签名，请保存。之后无论扫描是在网页、CI 还是接口发起，结束时都会收到通知；也可用 `scope=project` 加 `project_id` 只订阅一个项目。`POST /callbacks/{id}/test` 发送一条 `callback.test` 检查连通性。

回调地址不能是回环或链路本地地址，内网地址可以。

### 接收方要做的事

1. 校验来源（任选其一，过渡期两种都有效）：
   - 签名：`X-AICR-Signature` 等于 `sha256=` 加 `HMAC-SHA256(secret, X-AICR-Timestamp + "." + 原始请求体)` 的十六进制；并且时间戳与当前时间相差不超过 5 分钟。
   - 令牌：`Authorization: Bearer <回调令牌>` 或 `X-AICR-Callback-Token`。
2. 用 `event_id`（与请求头 `X-AICR-Event-Id` 相同）去重：重试和补发不会换 `event_id`。
3. 尽快返回 2xx（超时 15 秒），再异步处理。返回 5xx、408、429 或超时会在 30 秒、2 分钟、10 分钟、1 小时、6 小时后重试；返回其他 4xx 视为配置错误，不再重试。

签名校验示例（Python）：

```python
import hmac, hashlib, time

def verify(secret: str, headers, raw_body: bytes) -> bool:
    ts = headers["X-AICR-Timestamp"]
    if abs(time.time() - int(ts)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-AICR-Signature"])
```

收不到通知时，看 `GET /callbacks/{id}/deliveries?status=failed` 查原因，用 `POST /deliveries/{delivery_id}/redeliver` 补发。

## 3. 增量同步发现

```text
GET /api/v1/cicd/findings?updated_since=<上次的 server_time 减 10 秒>&page_size=500
```

- 循环翻页：把 `next_cursor` 作为 `cursor`，直到 `has_more` 为 false。翻页期间的新增或改判不会丢失或重复，被更新的发现以新版本出现在后面的页。
- 保存最后一页的 `server_time`，下次减去几秒作为 `updated_since`；用 `finding_id` + `updated_at` 去重。
- 默认只返回 `confirmed`、`false_positive`、`resolved`；`include_candidate=true` 同时返回待审核候选。
- `deleted: true` 的墓碑表示该发现在 AICR 里被删除（含删除项目、清理扫描），保留 90 天。
- 首次对接不传 `updated_since`，从头拉取；历史扫描在升级后由后台补齐稳定标识。

建议的兜底：收到 `scan.*` 通知后立即增量拉一次；另外每 5–10 分钟增量拉一次，每天全量重拉一次。

## 4. 用稳定标识判断复现和修复

| 字段 | 用法 |
|---|---|
| `finding_id` | 去重主键。同一项目同一分支里，同一问题在多次扫描中不变；代码上方插入行、缩进变化、文件改名不改变它。 |
| `first_seen_scan_id` / `last_seen_scan_id` | 首次和最近一次发现它的扫描。 |
| `status` | `candidate` 待审核，`confirmed` 已确认，`false_positive` 误报（`review_comment` 一定有理由），`resolved` 已修复。 |
| `status_changed_at` | 状态最近一次变化的时间。 |

- **复现**：已关闭的 `finding_id` 再次出现且 `status` 回到 `confirmed`/`candidate`。
- **已修复**：同一分支上一次完整的全量扫描（`full` 或 `agent`，状态 `completed`，未限定文件范围）不再发现它，状态变为 `resolved`，`scan_id` 指向这次扫描。增量扫描、失败或部分完成的扫描不会把问题判为已修复。
- **误报**：在 AICR 里标为误报（或选择“误报原因”）后，`status` 变为 `false_positive`，`reviewed_by` 为审核人；之后的自动扫描不会把它改回来。

## 5. 发现新扫描

```text
GET /api/v1/cicd/scans?created_since=<上次检查时间>
GET /api/v1/cicd/scans?finished_since=<上次检查时间>&status=completed
```

`trigger_source` 表示扫描来源（`web` 网页，含定时扫描；`cicd` 流水线与仓库 Webhook；`api` 外部系统，发起扫描时传 `"trigger_source": "api"`）。`GET /api/v1/cicd/projects` 列出令牌可见的项目和分支。

## 6. 由漏洞管理系统发起复测

```bash
curl -X POST "$AICR/api/v1/cicd/scan" -H "X-AICR-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"project_id": "<项目>", "scan_type": "full", "trigger_source": "api"}'
```

扫描结束后全局回调收到 `scan.completed`；增量拉取即可看到复测关闭（`resolved`）或复现的发现。
