# AICR - AI 代码审计平台

> 商业级 AI 代码安全审计平台，基于 LLM + Agent + RAG 实现深度代码分析

## 技术栈

| 层级 | 技术 |
|------|------|
| 后端 | Go 1.25 + Gin + GORM |
| 数据库 | PostgreSQL 12+（pgvector 可选，未安装时自动使用文件向量存储） |
| 缓存 | Redis 7 |
| 前端 | React 18 + TypeScript + Vite + Ant Design + Tailwind CSS |
| AI | OpenAI/Claude/Gemini/DeepSeek/Qwen 等 LLM + RAG |
| 部署 | Docker + Docker Compose |

## 核心特性

- **License 授权系统**：Ed25519 签名 + 硬件指纹绑定，防破解
- **多认证方式**：本地、LDAP、邮件双因素、TOTP（Google/Microsoft Authenticator）
- **RBAC 权限**：超级管理员 / 部门管理员 / 普通成员 / 审计员
- **AI 审计引擎**：多 Agent 协作 + RAG 检索增强
- **CI/CD 集成**：RESTful API + Token 认证
- **代码保护**：garble 混淆 + 二进制加固

## 快速开始

### 1. 环境准备

```bash
# 复制环境配置
cp .env.example .env

# 编辑 .env，修改数据库密码、JWT Secret、LLM API Key 等
```

### 2. Docker 部署

```bash
# 启动所有服务
docker compose up -d

# 查看日志
docker compose logs -f backend

# 停止
docker compose down
```

### 3. 访问

- 前端：http://localhost
- API：http://localhost:8080/api/v1
- 初始管理员：admin@aicr.local；首次访问 `/setup` 设置密码

### 4. 安装 License

登录后进入「系统设置 → License 授权」，上传 `.lic` 授权文件。

## 文档

设计记录、配置说明与扫描复盘见 [docs/README.md](docs/README.md)。

## License

RAG 向量索引优先使用已连接 PostgreSQL 中的 pgvector（`rag_vectors`）。如果 pgvector 未安装或无法创建，后端不会因此启动失败，而是自动使用 `VECTOR_DB_PATH` 指定的文件向量存储；Docker Compose 会将该目录持久化到 `vector_data` 卷。

Copyright © 2026 AICR. All rights reserved.

本软件为商业软件，未经授权不得使用、复制或分发。
