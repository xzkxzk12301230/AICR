# AICR Linux 一键部署包

本部署包面向 64 位 x86 服务器，支持 Ubuntu/Debian 和 CentOS/RHEL/Rocky/AlmaLinux 系发行版。应用镜像全部随包交付，目标服务器不需要 Go、Node.js 或源代码。

## 安装

```bash
tar -xzf aicr-VERSION-linux-amd64-offline.tar.gz
cd aicr-VERSION
sudo ./install.sh
```

默认安装到 `/opt/aicr`，监听服务器的 `80` 端口。常用参数：

```bash
sudo ./install.sh --port 8088
sudo ./install.sh --install-dir /data/aicr --port 8088
sudo ./install.sh --license /path/customer.lic --license-public-key 'BASE64_PUBLIC_KEY'
```

安装完成后，在 `/opt/aicr/.env` 中填写 `LLM_API_KEY`、模型地址等业务配置，然后执行 `sudo aicrctl restart`。如果服务器启用了防火墙，还需要按实际监听端口放行 TCP 访问；安装脚本不会修改现有防火墙策略。

如果目标服务器完全无法访问互联网，需要提前安装 Docker Engine 及 Docker Compose v2。包内已经包含 AICR、PostgreSQL、Redis 和 Neo4j 镜像，不需要连接镜像仓库。

## License 激活

没有随安装命令提供 License 时，后端会进入受限激活模式，以便取得容器环境对应的机器码；受保护的业务接口仍然不可用。发布包构建时必须嵌入 License 公钥。

```bash
sudo aicrctl license machine-code
sudo aicrctl license install /path/customer.lic --public-key 'BASE64_PUBLIC_KEY'
```

第二条命令会启用严格模式并重启后端验证 License；验证失败时会自动回滚。

## 运维命令

```bash
sudo aicrctl status
sudo aicrctl logs backend
sudo aicrctl restart
sudo aicrctl backup
sudo aicrctl doctor
```

升级时解压新版本，然后执行：

```bash
sudo aicrctl update /path/to/aicr-NEW_VERSION
```

普通卸载保留数据；彻底清理必须显式确认：

```bash
sudo aicrctl uninstall
sudo aicrctl uninstall --purge --yes
```

## 构建交付包

在安装了 Docker 的构建机上，从源码根目录执行：

```bash
chmod +x scripts/build-linux-package.sh
./scripts/build-linux-package.sh 3.0.4.10
```

如果构建机的 `/tmp` 或默认输出盘空间受限，可以把临时目录放到大容量磁盘：

```bash
./scripts/build-linux-package.sh 3.0.4.10 --output /data/aicr-release --tmp-dir /data/aicr-tmp
```

沙箱镜像的 Go 下载默认使用 `golang.google.cn`，失败时自动回退到 `go.dev`；也可以覆盖镜像地址：

```bash
GO_DOWNLOAD_BASE=https://go.dev/dl ./scripts/build-linux-package.sh 3.0.4.10
```

构建脚本会优先读取 `keys/license_public_key.txt`，也可以显式传入：

```bash
./scripts/build-linux-package.sh 3.0.4.10 --license-public-key 'BASE64_PUBLIC_KEY'
```

产物位于 `release/`。如镜像已经构建并拉取，可使用 `--reuse-images` 仅重新组装交付包。
