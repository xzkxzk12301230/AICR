# PHP CVE-2026-109618 / CVE-2026-109619 资产初筛

`php_cve_2026_audit.py` 从 IP 或 CIDR 清单发现指定端口上的 HTTP / HTTPS 服务，根据响应头中的 PHP 版本，初筛这两个漏洞的潜在影响。需要 Python 3.10 或更高版本，仅使用标准库。

**本脚本不能确认漏洞不存在。** 它不执行利用验证，不触发内存耗尽或崩溃，也不执行服务器命令。没有 PHP 响应头、无法连接、版本看起来已修复，都不能证明整个资产安全。所有结果均无 `SAFE` 状态。

## 快速开始

在仓库根目录创建 `ips.txt`，每行一个 IP 或 CIDR。以下使用文档专用示例地址；运行前替换为已获授权的企业资产：

```text
192.0.2.10
198.51.100.0/29
2001:db8::10
```

执行扫描：

```powershell
python scripts/php_cve_2026_audit.py --targets ips.txt --output php_audit
```

生成 `php_audit.json` 和 `php_audit.csv`。默认检查端口 `80,443,8000,8080,8443,8888`，使用 `HEAD /`，并发数为 16，全局每秒最多开始 10 次连接，每次连接或探测超时为 3 秒。

已有输出文件不会被覆盖；重复扫描或尝试下面的其他命令时，请改用新的 `--output` 前缀。

指定企业实际使用的 Web 端口，并降低请求速率：

```powershell
python scripts/php_cve_2026_audit.py --targets ips.txt --ports 80,443,8080-8082,8443 --workers 8 --rate 5 --timeout 5 --output php_audit
```

端口参数支持 `1-65535`，但默认端口集合不覆盖所有服务。应结合资产清单选择端口；扩大端口范围会显著增加扫描任务。

## 补充域名和路径

只有 IP 时仍然可以扫描，但一个 IP 可以承载多个虚拟主机。直接访问 IP 通常只获得默认站点。证书、重定向、默认首页或反向 DNS 都不能列出所有站点。

如能从 CMDB、DNS 管理记录或 Web 服务配置获得域名，创建 `vhosts.csv`，使用表头 `ip,hostname`：

```csv
ip,hostname
192.0.2.10,portal.example.com
192.0.2.10,api.example.com
2001:db8::10,admin.example.com
```

```powershell
python scripts/php_cve_2026_audit.py --targets ips.txt --vhosts vhosts.csv --output php_audit
```

只填写明确获授权的 IP 与域名对应关系。脚本直接连接清单中的 IP，并为指定域名设置 HTTP `Host` 和 HTTPS TLS SNI；不会通过域名解析将扫描转向另一个 IP。直接以 IP 访问的探测也会保留。脚本不自动跟随重定向。

已知某条无副作用的业务路径会经过 PHP 时，可重复使用 `--path`：

```powershell
python scripts/php_cve_2026_audit.py --targets ips.txt --vhosts vhosts.csv --path / --path /index.php --output php_audit
```

默认 `HEAD` 可能被服务拒绝，或者与 `GET` 走不同的处理逻辑。对已确认无副作用的路径，可使用 `GET` 获取响应头：

```powershell
python scripts/php_cve_2026_audit.py --targets ips.txt --method GET --path /index.php --output php_audit_get
```

脚本只分析响应头，不保存响应正文或 Cookie。不要将退出登录、删除、触发任务等有副作用的路径作为扫描路径。

## 参数

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--targets` | 必填 | IP / CIDR 清单文件 |
| `--output` | `php_audit` | 输出前缀，生成 `.json` 和 `.csv`；拒绝覆盖已有文件 |
| `--ports` | `80,443,8000,8080,8443,8888` | 逗号分隔的端口或端口范围，合法范围为 1–65535 |
| `--workers` | `16` | 并发数，最大 128 |
| `--rate` | `10` | 全局每秒连接启动速率；不是每个线程各自的速率 |
| `--timeout` | `3` | 每次连接或探测的超时秒数，不是整次扫描的时间上限 |
| `--max-hosts` | `4096` | 限制目标 IP 数量，防止 CIDR 意外展开过大 |
| `--max-probes` | `1000000` | 限制 IP × 端口的 TCP 发现任务数；不等于包含虚拟主机、路径后的 HTTP 请求总数 |
| `--max-http-probes` | `1000000` | 限制 HTTP/HTTPS 请求的理论上限，计算时包含所有 IP、端口、虚拟主机及路径；关闭端口不发送 HTTP 请求 |
| `--method` | `HEAD` | `HEAD` 或 `GET`，只分析响应头 |
| `--path` | `/` | 已知无副作用的路径，可重复指定 |
| `--vhosts` | 未指定 | 明确授权的 `ip,hostname` CSV 映射 |
| `--insecure` | 关闭 | 跳过 TLS 证书验证，并在结果中记录 |

默认启用 TLS 证书验证。直接访问 IP 时，证书可能只包含域名；此时优先补充正确的域名映射。对已确认目标身份的内网自签证书服务，可按需加 `--insecure`，但结果中的证书验证状态不能作为可信服务器身份的证明。

## 如何解读结果

两个 CVE 在受支持稳定分支中的首个修复版本相同：

| PHP 分支 | 首个修复版本 |
| --- | --- |
| 8.2 | 8.2.35 |
| 8.3 | 8.3.36 |
| 8.4 | 8.4.27 |
| 8.5 | 8.5.12 |

脚本的版本判断来自 HTTP 响应头，不是服务器上的软件包清单或漏洞触发验证。

| 状态 | 含义及后续动作 |
| --- | --- |
| `SUSPECTED_AFFECTED` | 观察到可能受影响的 PHP 版本；优先核对实际运行版本与供应商补丁，不能仅凭版本头认定可利用。 |
| `REPORTED_FIXED_VERSION` | 响应头报告的版本达到该分支修复阈值；仍需核对实际 Web 运行时、其他站点和所有后端。 |
| `UNKNOWN_PHP_VERSION` | 有 PHP 相关证据，但没有可用于判断的完整版本；需要主机侧清单。 |
| `UNKNOWN_NO_PHP_EVIDENCE` | 本次响应头没有 PHP 证据；隐藏版本头、静态首页或错误虚拟主机都可能造成此结果。 |
| `UNKNOWN_PROTOCOL` | 未取得可用于判断的 HTTP / HTTPS 响应，或协议 / TLS 探测出现问题；不能排除漏洞。 |
| `UNKNOWN_TCP` | TCP 连接失败、被拒绝或超时等；说明当前扫描位置无法完成此端口检查，不能排除漏洞。 |
| `UNKNOWN_VERSION_RANGE` | 版本不在明确支持的判断范围，例如未来、未列入规则或预发布版本；需要人工核验。 |

以下情况尤其容易造成误判：

- PHP 可关闭 `X-Powered-By`。Web 服务器或代理还可能删除、改写或缓存响应头。
- 同一个 IP、同一个负载均衡入口或不同路径，可能对应不同 PHP 版本。一次响应不代表全部工作进程或后端节点。
- Linux 发行版、商业 LTS 或设备供应商可能回移安全补丁，而保留较旧的上游版本号。需使用完整软件包版本和供应商公告核验。
- PHP 8.1 及更旧版本已不接受 PHP 项目的常规更新；仍需核对供应商补丁或升级，不能仅因版本老旧就忽略回移补丁的可能性。
- 配置缓解、WAF 拦截、使用 FPM、返回 403，均不能证明漏洞已经修复。

JSON 的 `completed_port_tasks`、`planned_port_tasks`、`scan_complete` 表示计划的扫描工作是否完成。**即使 `scan_complete` 为真，也只表示本次指定范围执行完成，不表示所有资产、所有虚拟主机已覆盖，或漏洞不存在。** TCP 与协议问题保留在结果中，应与版本发现一并处理。顶层及每个 IP 的 `absence_confirmed` 始终为 `false`。意外的内部错误会写入 `internal_errors` 并令扫描标记为未完整完成。

退出码：

- `0`：扫描执行完成，不代表未发现漏洞，也不代表资产安全。
- `2`：输入无效或出现执行错误；检查终端错误信息与已有输出。
- `130`：用户中断；不得把部分结果作为完整扫描结论。

## 闭环核验

对于 `SUSPECTED_AFFECTED` 和各类 `UNKNOWN_*`，结合主机、容器、CMDB 或软件包管理信息核验。确认实际提供 Web 请求的 PHP 运行时与补丁状态，覆盖各虚拟主机、FPM 池、容器和负载均衡后端。单独执行 `php -v` 可能只看到 CLI 版本，与线上 FPM 或 mod_php 不同。

升级后应重启或替换实际提供请求的 PHP 工作进程，并核对所有后端已加载更新。发行版回移补丁应保留供应商公告和软件包版本作为证据。仅凭远程版本头不能完成“确认不存在”的结论。

## 测试与参考

本实现的验证仅针对本地测试服务与模拟响应，没有对真实资产执行扫描。运行测试：

```powershell
python -m unittest discover -s scripts -p test_php_cve_2026_audit.py -v
```

版本规则依据 2026-10-24 核对的官方公告：

- [PHP 官方安全公告与版本说明](https://www.php.net/archive/2026.php#2026-10-21-5)
- [CVE-2026-109618：RCE via OOM corruption](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
- [CVE-2026-109619：RCE via stale global state](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)
- [PHP `expose_php` 配置说明](https://www.php.net/manual/en/ini.core.php#ini.expose-php)
- [Apache 名称虚拟主机匹配规则](https://httpd.apache.org/docs/2.4/vhosts/name-based.html)

规则只针对标题中的两个 CVE，不代表对 PHP 其他漏洞的评估。
