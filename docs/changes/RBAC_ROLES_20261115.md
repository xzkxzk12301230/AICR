# 角色权限收紧与新增「安全运营」角色（2026-11-15）

依赖：PR #17（fix/logic-review-high）。

## 权限模型

所有项目/扫描/漏洞的可见范围与写权限统一由 `backend/internal/handlers/access_scope.go` 决定：

| 角色 | 项目/扫描/漏洞/报告可见范围 | 漏洞审计（复核、确认、驳回、关误报、改状态、复核意见） | 建/改/删项目、发起扫描、项目配置 | 成员/部门/系统设置 | 审计日志 | 漏洞统计 |
|---|---|---|---|---|---|---|
| super_admin | 全部 | 是 | 是 | 是 | 是 | 全局 |
| dept_admin | 本部门 + 自己创建/参与 | 有项目写权限的项目 | 同前 | 本部门 member 与 auditor（只能授予 member） | 否 | 可见项目 |
| member | 仅自己创建/参与（去掉部门范围） | 有项目写权限的项目 | 自己的/有写权限的项目 | 否 | 否 | 可见项目 |
| security_officer（安全运营） | 全部（只读） | 全部项目（含改严重级别） | 否 | 否 | 否 | 全局 |
| auditor（审计） | 仅全局项目名列表（id、名称、部门、创建时间）；详情/扫描/漏洞/报告 403 | 否 | 否 | 否 | 全局只读 | 全局（仅计数） |

- security_officer、auditor、dept_admin 只能由 super_admin 授予；dept_admin 只能授予 member。
- dept_admin 可管理**本部门**的 member 和 auditor（查看、编辑、重置密码、启用/禁用、删除、把 auditor 降为 member）；不能新建 auditor、不能把任何人改成 auditor、不能把 auditor 改成 dept_admin/security_officer/super_admin，也不能把成员移到其他部门。其他部门的 auditor、所有 security_officer 由 super_admin 管理。
- security_officer 通过审计接口（`PUT /findings/:id`、`PATCH /agent-tasks/:task_id/findings/:finding_id` 及其 `/status`）只能改 `status`、`severity`、`confidence`、`review_comment`，改标题、代码、修复建议等内容返回 403。
- 抑制规则对 security_officer 仍返回 403；误报反馈放行（未改）。
- member 仪表盘只统计自己创建和参与的项目（未改）。
- API Token 跟随其所属用户的当前角色：security_officer/auditor 的 token 不能触发扫描，auditor 的 token 读不到项目数据。

## 新增/调整接口

- `GET /api/v1/projects`：对 auditor 不再返回 403，改为返回全局、未删除项目的精简列表 `{items: [{id, name, department_name, created_at}], total, page, page_size, minimal: true}`（DTO `projectNameItem`，不含 repo_url、凭据、描述、负责人、扫描配置）。`search` 只匹配项目名，`include_deleted` 对 auditor 无效，`page_size` 上限 500。项目详情、项目成员、扫描、漏洞、报告对 auditor 仍为 403；CI/CD API Token 仍读不到项目。
- `PATCH /api/v1/agent-tasks/:task_id/findings/:finding_id`（及 `/status`）：新增 `severity` 字段（critical/high/medium/low/info，非法值 400），所有漏洞审计角色可用；改完会刷新扫描的严重级别计数。

- 新增 `GET /api/v1/findings/stats`：只返回计数（按严重级别、状态、已关闭、待复核、修复情况）。
- `GET /api/v1/audit-logs`：由 super_admin 扩展到 super_admin + auditor。
- `GET /api/v1/dashboard/stats`：非全局角色按可见项目计数。
- `POST /api/v1/llm/test-connection`、`/llm/test-embedding`：增加写角色限制。

## 前端

- 审计员的「漏洞统计」页下方新增只读项目名列表（名称、部门、创建时间），不能点进详情。
- 安全运营：漏洞列表卡片和漏洞详情底部新增严重级别下拉；Agent 任务发现列表的严重级别列对漏洞审计角色可直接修改。

## 测试

`backend/internal/handlers/rbac_access_matrix_test.go`（PostgreSQL 端到端部分需 `AICR_TEST_DATABASE_URL`）新增/调整：

- auditor 的 `GET /projects` 只含 `id/name/department_name/created_at`，全局可见，不含仓库地址、描述、凭据等；按名搜索、不返回已删除项目；项目成员接口 403。
- security_officer 通过 PUT 和两个 PATCH 接口改 severity 成功、计数同步；夹带内容字段、改修复建议仍 403；非法 severity 400；auditor/无关 member 403。
- dept_admin 对本部门 auditor 的查看/编辑/重置密码/禁用/启用成功；对其他部门 auditor 全部 403；不能新建 auditor、不能把 member 或 auditor 改成 auditor/dept_admin/security_officer/super_admin；super_admin 能管理全部 auditor。
- `registration_security_test.go` 的启用/禁用权限表补充本部门/其他部门 auditor 与 security_officer 目标。
