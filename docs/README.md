# AICR 文档索引

`backend/configs/` 以前混放了配置说明、实现记录和扫描复盘。现在按用途分为三类，另有接口说明放在 `api/`：

| 目录 | 内容 | 什么时候看 |
|---|---|---|
| `guides/` | 长期有效的部署、配置和运维说明 | 部署、接入模型、排查扫描问题 |
| `changes/` | 某次功能或修复的实现记录（设计、开关、验证） | 想知道某个机制为什么这样设计 |
| `postmortems/` | 针对具体扫描任务的复盘与对照 | 追溯某条回归测试的来历 |

文件名中的日期是写作日期，内容可能已被后续改动覆盖；以代码和测试为准。

## api

| 文件 | 主题 |
|---|---|
| [cicd-openapi.yaml](api/cicd-openapi.yaml) | `/api/v1/cicd` 接口的 OpenAPI 说明（标注了 2026-10-15 新增的接口和字段） |

## guides

| 文件 | 主题 |
|---|---|
| [SUPPORT_MATRIX.md](guides/SUPPORT_MATRIX.md) | 语言、框架、入口识别与安全模型支持矩阵 |
| [CI_INTEGRATION.md](guides/CI_INTEGRATION.md) | CLI、质量门禁、基线对比、PR/MR 评论、SARIF 上传 |
| [VULN_MGMT_INTEGRATION.md](guides/VULN_MGMT_INTEGRATION.md) | 漏洞管理系统对接：稳定发现标识、增量同步、全局回调、签名校验 |
| [EVALUATION.md](guides/EVALUATION.md) | 标注集评测、公开基准导入、回放与稳定性指标 |
| [SCAN_HEALTH.md](guides/SCAN_HEALTH.md) | 扫描自检报告、检索不变式与检索回放 |
| [AUDIT_KNOWLEDGE.md](guides/AUDIT_KNOWLEDGE.md) | 审计知识包准入流程 |
| [SEC_LLM_PROVIDER.md](guides/SEC_LLM_PROVIDER.md) | 公司内部 SEC LLM 提供方接入 |
| [SEC_SCAN_DIAGNOSTICS.md](guides/SEC_SCAN_DIAGNOSTICS.md) | SEC 扫描诊断与恢复 |
| [GIT_ALLOWLIST_DEPLOYMENT_20260918.md](guides/GIT_ALLOWLIST_DEPLOYMENT_20260918.md) | Git 自定义端口/内网仓库白名单部署 |
| [GIT_ALLOWLIST_UI_20260918.md](guides/GIT_ALLOWLIST_UI_20260918.md) | Git 白名单前端管理 |

## changes

| 日期 | 文件 | 主题 |
|---|---|---|
| 2026-10-15 | [VULN_MGMT_INTEGRATION_20261015.md](changes/VULN_MGMT_INTEGRATION_20261015.md) | 对接漏洞管理系统的接口改造（R1–R7）与变更日志 |
| 2026-10-13 | [HARDENING_20261013.md](changes/HARDENING_20261013.md) | 提示词注入防护、评测与 CI、覆盖面、成本、CI/CD 与修复闭环、平台安全、工程化 |
| 2026-10-13 | [FP_REDUCTION_AND_RECALL_20261013.md](changes/FP_REDUCTION_AND_RECALL_20261013.md) | 降低误报与提高检出率 |
| 2026-09-17 | [PROMPT_AUTH_LOGIN_LIMIT_FIX_20260917.md](changes/PROMPT_AUTH_LOGIN_LIMIT_FIX_20260917.md) | 提示词全局权限与登录限流 |
| 2026-09-17 | [REGISTRATION_REPOSITORY_SSRF_FIX_20260917.md](changes/REGISTRATION_REPOSITORY_SSRF_FIX_20260917.md) | 注册审批与 Git 仓库 SSRF |
| 2026-09-17 | [TOTP_INFORMATION_DISCLOSURE_FIX_20260917.md](changes/TOTP_INFORMATION_DISCLOSURE_FIX_20260917.md) | TOTP 与信息披露 |
| 2026-09-12 | [QMS_P0_PERFORMANCE_20260912.md](changes/QMS_P0_PERFORMANCE_20260912.md) | 大项目扫描 P0 性能 |
| 2026-09-12 | [QMS_P1_PERFORMANCE_20260912.md](changes/QMS_P1_PERFORMANCE_20260912.md) | 复用索引与候选证据 |
| 2026-09-08 | [P2_EVIDENCE_RECOVERY_AND_RUNTIME_20260908.md](changes/P2_EVIDENCE_RECOVERY_AND_RUNTIME_20260908.md) | 定向补证与风险二次复核 |
| 2026-09-07 | [P1_CROSS_FILE_EVIDENCE_20260907.md](changes/P1_CROSS_FILE_EVIDENCE_20260907.md) | 跨文件证据与分类复核 |
| 2026-09-07 | [P0_DETECTION_RECALL_20260907.md](changes/P0_DETECTION_RECALL_20260907.md) | 检出率与评估修复 |

## postmortems

| 日期 | 文件 | 主题 |
|---|---|---|
| 2026-09-21 | [SCAN_0921_1449_EVIDENCE_CLOSURE.md](postmortems/SCAN_0921_1449_EVIDENCE_CLOSURE.md) | 导出分析与补证修复 |
| 2026-09-18 | [SCAN_0918_STRATEGY_REVIEW.md](postmortems/SCAN_0918_STRATEGY_REVIEW.md) | 扫描复盘与策略修复 |
| 2026-09-18 | [SCAN_0918_2026_EVIDENCE_CLOSURE.md](postmortems/SCAN_0918_2026_EVIDENCE_CLOSURE.md) | 自动补证分析与修复 |
| 2026-09-18 | [SCAN_0918_1121_EVIDENCE_CLOSURE.md](postmortems/SCAN_0918_1121_EVIDENCE_CLOSURE.md) | 自动补证问题复盘 |
| 2026-09-17 | [SCAN_18H_FOUR_FIXES_20260917.md](postmortems/SCAN_18H_FOUR_FIXES_20260917.md) | 18h 扫描四项修复 |
| 2026-09-16 | [SCAN_19H_WARNINGS_FIX_20260916.md](postmortems/SCAN_19H_WARNINGS_FIX_20260916.md) | 补证与大仓库超时 |
| 2026-09-16 | [SCAN_0916_INTERRUPTION_FIX.md](postmortems/SCAN_0916_INTERRUPTION_FIX.md) | 扫描中断分析与修复 |
| 2026-09-15 | [SCAN_ALL_AUDIT_COMPARISON_20260915.md](postmortems/SCAN_ALL_AUDIT_COMPARISON_20260915.md) | 五项目扫描对比 |
| 2026-09-11 | [SCAN_ALL_AUDIT_COMPARISON_20260911.md](postmortems/SCAN_ALL_AUDIT_COMPARISON_20260911.md) | 四项目扫描对照 |
| 2026-09-11 | [SCAN_AUDIT_COMPARISON_20260911.md](postmortems/SCAN_AUDIT_COMPARISON_20260911.md) | 扫描问题分析 |
| 2026-09-10 | [SCAN_AUDIT_COMPARISON_20260910.md](postmortems/SCAN_AUDIT_COMPARISON_20260910.md) | JavaSecurity / Monica 对照 |
| 2026-09-10 | [MONICA_SCAN_20260910.md](postmortems/MONICA_SCAN_20260910.md) | Monica 扫描分析 |
| 2026-09-10 | [MONICA_SOURCE_AUDIT_20260910.md](postmortems/MONICA_SOURCE_AUDIT_20260910.md) | Monica 源码审计基线 |
