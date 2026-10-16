# 检索回放语料

每个子目录是一个历史上出过问题的检索场景：

- `source/`：最小化的源码树，路径与当时的请求一致；
- `case.json`：当时模型提出的检索请求（`lookups`），以及正确回答必须满足的条件。

`go test ./internal/services/scan -run TestLookupReplayCorpus` 会用当前检索器回放全部用例，并检查：

1. 检索不变式（`internal/services/scan/lookup_invariants.go`）：既无源码也无说明、可对应的文件未被解析、请求的行没有返回、返回的源码不含所请求的标识符、所请求的声明行未返回；
2. 用例自己的条件：`must_deliver`（返回的某个文件必须包含某段源码）、`must_missing`（必须报告的缺口）、`must_feedback`（必须出现的说明），以及 `must_not_missing`、`must_not_feedback`（不得出现的缺口或说明）。

## 新增用例

扫描自检报告或 `scancheck replay` 报出检索违例后：

1. 从导出包中复制该次请求（`finding` 的 `file_path`/`line_number` 和 `requests`）；
2. 在 `source/` 中放入复现所需的最少源码，保持相同的相对路径；
3. 写明 `description`（日期、项目、现象）和正确回答必须满足的条件；
4. 先确认修复前该用例失败，再修复检索器。
