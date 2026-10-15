# CI/CD 集成

`aicr` 是只依赖 Go 标准库的命令行客户端（源码 `backend/cmd/aicr`，发布包里为 `bin/aicr-<os>-<arch>`）。AICR 服务端不提供该文件的下载地址；请把它放进内部制品库或 runner 镜像，下文示例用变量 `AICR_CLI_URL` 表示其下载地址。它在流水线里触发扫描、等待完成、按质量门禁给出退出码，并可把结果写成 SARIF、GitHub Actions 注解、PR/MR 评论。

退出码：`0` 门禁通过，`1` 门禁未通过，`2` 参数错误、鉴权失败、扫描失败或超时。

## 1. 准备

1. 在 AICR 中为 CI 创建 API Token，作用域至少包含 `scan:trigger`、`scan:read`、`finding:read`。可在「项目范围」里只勾选流水线涉及的项目；令牌可轮换，旧令牌在宽限期内仍可使用。对接漏洞管理系统（列出扫描、全局回调、增量同步发现）见 [VULN_MGMT_INTEGRATION.md](VULN_MGMT_INTEGRATION.md)。
2. 在 CI 中保存为密钥 `AICR_TOKEN`，并配置 `AICR_SERVER`（如 `https://aicr.example.com`）和 `AICR_PROJECT`（项目 ID）。

## 2. 常用命令

```bash
# PR/MR：只扫描相对目标分支改动的文件，只让新增的 High 及以上问题阻断
aicr scan --diff origin/main --fail-on high --baseline latest --new-only --sarif-out aicr.sarif

# 主干：全量扫描，作为后续 PR 的基线
aicr scan --scan-type full --fail-on none

# 对已有扫描重新评估门禁
aicr gate --scan <scan-id> --fail-on critical --tiers confirmed
```

| 参数 | 说明 |
|---|---|
| `--diff <ref>` | 与 `<ref>` 的合并基点比较，把新增/修改/重命名的文件作为增量扫描范围，同时发送 base/head 提交号。需要完整历史（GitHub `fetch-depth: 0`，GitLab `GIT_DEPTH: 0`）。 |
| `--fail-on` | `critical`、`high`（默认）、`medium`、`low`，或 `none`（只报告不阻断）。 |
| `--tiers` | 参与门禁的置信等级，默认 `confirmed,likely`。加上 `needs_review` 会让待复核项也阻断。 |
| `--baseline` | `latest`：本项目在此之前最近一次完成的全量扫描；或指定扫描 ID。 |
| `--new-only` | 只有基线中不存在的问题才阻断。跨提交比对不看行号，看文件、漏洞类别、函数和报告语句，代码挪动位置不算新问题。 |
| `--max-blocking` | 容忍的阻断数量，默认 0。 |
| `--sarif-out` / `--json-out` | 保存 SARIF 报告 / 门禁结果 JSON。 |
| `--github-annotations` | 输出 `::error file=…,line=…` 注解（在 GitHub Actions 中默认开启）。 |
| `--github-pr-comment` | 更新一条汇总评论，并对改动文件上的新问题发行内评论；同一问题不会重复评论。 |
| `--github-upload-sarif` | 把 SARIF 上传到 GitHub Code Scanning。 |
| `--gitlab-mr-comment` | 更新一条汇总备注，并在 MR 改动行上开讨论。 |

评论与上传失败只打印警告，不改变门禁结论。

服务端接口：`GET /api/v1/cicd/scan/:id/gate?fail_on=high&tiers=confirmed,likely&baseline=latest&new_only=true`，返回阻断项、各等级/严重度计数、新增/已有/已修复数量。

## 3. GitHub Actions

```yaml
name: AICR
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write      # --github-pr-comment
  security-events: write    # --github-upload-sarif
jobs:
  aicr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Download aicr
        run: curl -fsSL -o aicr "$AICR_CLI_URL" && chmod +x aicr
        env:
          AICR_CLI_URL: ${{ vars.AICR_CLI_URL }}
      - name: Scan
        run: ./aicr scan --diff origin/${{ github.base_ref }} --fail-on high --baseline latest --new-only --github-pr-comment --github-upload-sarif
        env:
          AICR_SERVER: ${{ vars.AICR_SERVER }}
          AICR_PROJECT: ${{ vars.AICR_PROJECT }}
          AICR_TOKEN: ${{ secrets.AICR_TOKEN }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

门禁汇总会写入 `GITHUB_STEP_SUMMARY`。若组织不允许 `security-events: write`，可以改用 `--sarif-out aicr.sarif` 加 `github/codeql-action/upload-sarif`。

## 4. GitLab CI

```yaml
aicr:
  stage: test
  image: alpine:3.20
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - apk add --no-cache git curl
    - curl -fsSL -o aicr "$AICR_CLI_URL" && chmod +x aicr
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - ./aicr scan --diff "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --fail-on high --baseline latest --new-only --gitlab-mr-comment --sarif-out gl-aicr.sarif
  artifacts:
    when: always
    paths: [gl-aicr.sarif]
```

`--gitlab-mr-comment` 需要 `AICR_GITLAB_TOKEN`：具有 `api` 作用域的项目或组访问令牌（`CI_JOB_TOKEN` 不能发表 MR 备注）。

## 5. 安全说明

- `GET /api/v1/cicd/scan/:id/sarif` 现在与其他 CI/CD 接口一样校验 Token 作用域与项目权限。此前它只检查请求头是否存在，任何非空 Token 都能下载任意扫描的 SARIF。
- `aicr` 不在仓库中写入任何文件，除非显式指定 `--sarif-out` / `--json-out`。
