# Git 自定义端口/内网仓库部署白名单

> 更新：现已支持前端管理，应使用“系统设置 → Git 访问白名单”，无需配置环境变量。下文环境变量方式仅作旧版本迁移参考；详见 GIT_ALLOWLIST_UI_20260918.md。

`http://dev.redxun.cn:18080/project/qms/iqc.git` 使用非标准端口。当前策略要求非标准端口（即使公网 IP）及内网地址都显式放行，不能仅在前端填写地址。

## 推荐的低维护模式：只配置可信域名和端口

更新后端版本后，在部署 `.env` 中加入（其他域名为示例，请替换或删除）：

```dotenv
AICR_GIT_TRUSTED_HOSTS=dev.redxun.cn:18080,gitlab.corp.example:443,gitea.corp.example:3000
```

域名间用逗号分隔，不写协议和仓库路径。同一域名端口下的所有项目共用一次配置，无须逐仓库配置，也无须维护 IP。HTTP 默认端口是 80，HTTPS 是 443，SSH 是 22，配置中均需显式填写。只允许精确域名，不支持通配符。

这是信任域名 DNS 管理方的显式决策：每次解析所得普通内网/公网地址可变化，但每个结果仍经过特殊地址检查，实际连接固定在已校验 IP；本机、链路本地、元数据地址仍拒绝，跳转和 Git 代理绕过防护保持不变。域名控制权被攻陷后仍有其可指向其他普通内网服务的信任风险，高安全环境应继续使用下面的 CIDR 模式。

两个模式可同时存在。**同一域名:端口若已有 PRIVATE_ALLOWLIST 条目，CIDR 约束优先，不会被域名模式绕过。** 有意将该主机迁移到域名模式时，仅移除其旧 CIDR 条目，保留其他主机的限制。

修改后在部署目录运行 `docker compose up -d --no-deps --force-recreate backend`，再运行 `docker compose exec backend printenv AICR_GIT_TRUSTED_HOSTS` 验证传入。单纯 restart 不更新环境。此变量是新增代码能力，旧镜像须先构建/安装新版本。

## 可选的严格模式：域名、端口与 IP/CIDR 同时绑定

1. 在实际后端容器中检查 DNS：`getent hosts dev.redxun.cn`；工具不可用时可用 `nslookup dev.redxun.cn`。由部署管理员核对真正的 Git 服务地址，不能将未经核验的解析结果自动放行。
2. 编辑实际运行 Compose 所用的 `.env`（Linux 安装包通常在安装目录，而非源码目录的示例文件）。例如，**仅假设已核验的地址为 10.20.30.40**：

   ```dotenv
   AICR_GIT_PRIVATE_ALLOWLIST='{"dev.redxun.cn:18080":["10.20.30.40/32"]}'
   ```

   必须替换为实际 IP。保留已有其他仓库条目，合并到同一个 JSON 对象，不要重复定义环境变量。IPv6 单地址用 /128；多个 A/AAAA 地址须逐个核验并配置。不要使用 0.0.0.0/0 或整个内网的大范围规则。

3. 在部署 Compose 目录执行 `docker compose up -d --no-deps --force-recreate backend`。单纯 `docker compose restart backend` 不会加载更新后的容器环境。使用自定义 Compose 文件或 --env-file 时沿用部署命令的对应参数。
4. 执行 `docker compose exec backend printenv AICR_GIT_PRIVATE_ALLOWLIST`，确认传入的是 JSON 值（不应包含外层单引号字符）。不要输出整个容器环境，以免泄露密钥。
5. 重新提交扫描。白名单通过只说明安全准入通过，后续仍需网络、仓库凭据和分支配置正确。

两个 Compose 模板都使用后端 env_file，支持以上变量。非 Docker 部署须将同名变量加入实际服务进程的环境后重启服务。

白名单仍由服务端部署管理员维护，这是先前确定的安全边界；本次没有增加可由普通用户修改的前端入口，也没有关闭 SSRF 防护。本机、元数据和其他特殊地址仍不可放行。

本次还将安全拒绝原因区分为：无效 JSON、无效 CIDR、非标准端口未配置、DNS 失败、特殊地址拒绝、内网条目缺失和 CIDR 不匹配。不会在错误中额外回显解析 IP、凭据或远端响应正文。
