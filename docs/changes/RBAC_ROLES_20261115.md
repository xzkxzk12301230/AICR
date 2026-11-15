# 角色权限收紧与新增「安全运营」角色（2026-11-15）

依赖：PR #17（fix/logic-review-high）。

## 权限模型

所有项目/扫描/漏洞的可见范围与写权限统一由 `backend/internal/handlers/access_scope.go` 决定：

| 角色 | 项目/扫描/漏洞/报告可见范围 | 漏洞审计（复核、确认、驳回、关误报、改状态、复核意见） | 建/改/删项目、发起扫描、项目配置 | 成员/部门/系统设置 | 审计日志 | 漏洞统计 |
|---|---|---|---|---|---|---|
| super_admin | 全部 | 是 | 是 | 是 | 是 | 全局 |
| dept_admin | 本部门 + 自己创建/参与 | 有项目写权限的项目 | 同前 | 本部门普通成员（只能授予 member） | 否 | 可见项目 |
| member | 仅自己创建/参与（去掉部门范围） | 有项目写权限的项目 | 自己的/有写权限的项目 | 否 | 否 | 可见项目 |
| security_officer（安全运营） | 全部（只读） | 全部项目 | 否 | 否 | 否 | 全局 |
| auditor（审计） | 无（403） | 否 | 否 | 否 | 全局只读 | 全局（仅计数） |

- security_officer、auditor 只能由 super_admin 授予；dept_admin 只能授予/管理 member。
- security_officer 通过审计接口只能改 `status`、`confidence`、`review_comment`，改标题、代码等内容返回 403。
- API Token 跟随其所属用户的当前角色：security_officer/auditor 的 token 不能触发扫描，auditor 的 token 读不到项目数据。

## 新增/调整接口

- 新增 `GET /api/v1/findings/stats`：只返回计数（按严重级别、状态、已关闭、待复核、修复情况）。
- `GET /api/v1/audit-logs`：由 super_admin 扩展到 super_admin + auditor。
- `GET /api/v1/dashboard/stats`：非全局角色按可见项目计数。
- `POST /api/v1/llm/test-connection`、`/llm/test-embedding`：增加写角色限制。
