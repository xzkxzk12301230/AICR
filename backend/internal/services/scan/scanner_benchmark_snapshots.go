package scan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aicr/platform/internal/models"
)

// These are reviewed SOURCE EXCERPTS from the local 2026-09-02 exports, not
// copied LLM verdict labels and not claims of a complete project audit. Full
// repositories/commit IDs were not included in those exports. Applicability is
// therefore pinned to the exact excerpt and path observed in a new source
// snapshot, never guessed from the project name or a finding's generated code.
type benchmarkSourceExcerpt struct {
	Case    curatedBenchmarkCase
	Source  string
	Scanner string
	Notes   string
}

var reviewedSourceBenchmarks = map[string][]benchmarkSourceExcerpt{
	"local/javasecurity-main": {
		{Case: curatedBenchmarkCase{ClusterID: "JSEC-SQL-001", Taxonomy: "sql_injection", Title: "simpleQuery 将方法参数直接拼接到 SQL", FilePath: "sql-injection/src/main/java/de/dominikschadow/javasecurity/customers/CustomerService.java", Severity: "high", EntryAnchor: "simpleQuery", EffectAnchor: "queryForList", Expectation: "report"},
			Source: `List<Customer> simpleQuery(String name) {
        String query = "SELECT * FROM customers WHERE name = '" + name + "' ORDER BY id";

        List<Map<String, Object>> rows = jdbcTemplate.queryForList(query);

        return mapRows(rows);
    }`, Notes: "方法参数直接进入拼接 SQL；不把相邻 escapedQuery 的防护套用到此方法。来自 JavaSecurity 导出 071a4fa1 的函数源码。"},
		{Case: curatedBenchmarkCase{ClusterID: "JSEC-KEY-001", Taxonomy: "sensitive_data", Title: "AES-GCM 私密密钥集明文写入文件", FilePath: "crypto-tink/src/main/java/de/dominikschadow/javasecurity/tink/aead/AesGcmWithSavedKey.java", Severity: "high", EntryAnchor: "generateAndStoreKey", EffectAnchor: "CleartextKeysetHandle.write", Expectation: "report"},
			Source: `public void generateAndStoreKey(File keyset) throws IOException, GeneralSecurityException {
        if (!keyset.exists()) {
            KeysetHandle keysetHandle = KeysetHandle.generateNew(KeyTemplates.get("AES128_GCM"));
            CleartextKeysetHandle.write(keysetHandle, JsonKeysetWriter.withFile(keyset));
        }
    }`, Notes: "对称私密密钥明文存储的固有弱点；不要求外部输入污点链，不扩展到公开密钥。"},
	},
	"local/monica-main": {
		{Case: curatedBenchmarkCase{ClusterID: "MONICA-SINK-NEG-001", Taxonomy: "sql_injection", Title: "CreateAccount 业务 execute 不能单独作为 SQL 执行点", FilePath: "app/Actions/Fortify/CreateNewUser.php", Severity: "high", EntryAnchor: "CreateAccount", EffectAnchor: "execute", Expectation: "not_report"}, Scanner: "sink_discovery",
			Source: `return app(CreateAccount::class)->execute([
            'first_name' => $input['first_name'],
            'last_name' => $input['last_name'],
            'email' => $input['email'],
            'password' => Arr::get($input, 'password'),
        ]);`, Notes: "仅校验危险调用发现器不能将业务派发误分类为 SQL；不证明 CreateAccount 的被调实现安全，也不抑制完整数据流检测。"},
		{Case: curatedBenchmarkCase{ClusterID: "MONICA-SINK-NEG-002", Taxonomy: "sql_injection", Title: "DestroyUser 业务 execute 不能单独作为 SQL 执行点", FilePath: "app/Actions/Jetstream/DeleteUser.php", Severity: "high", EntryAnchor: "DestroyUser", EffectAnchor: "execute", Expectation: "not_report"}, Scanner: "sink_discovery",
			Source: `public function delete($user)
    {
        $data = [
            'account_id' => Auth::user()->account_id,
            'author_id' => Auth::id(),
            'user_id' => $user->id,
        ];

        app(DestroyUser::class)->execute($data);
    }`, Notes: "仅验证 SQL 执行点分类；用户删除授权应独立检查。来自 Monica 导出 41fb9e2d 的函数源码。"},
		{Case: curatedBenchmarkCase{ClusterID: "MONICA-AUTH-REVIEW-001", Taxonomy: "object_authorization", Title: "联系人标签读取需要核实路由及 Vault 授权", FilePath: "app/Domains/Contact/ManageContact/Web/Controllers/ContactLabelController.php", Severity: "high", EntryAnchor: "Label::find", EffectAnchor: "paginate", Expectation: "review"},
			Source: `public function index(Request $request, string $vaultId, int $labelId)
    {
        $vault = Vault::findOrFail($vaultId);

        $contacts = Label::find($labelId)
            ->contacts()
            ->where('vault_id', $request->route()->parameter('vault'))
            ->where('listed', true)
            ->orderBy('created_at', 'asc')
            ->paginate(10);

        return Inertia::render('Vault/Contact/Index', [
            'layoutData' => VaultIndexViewHelper::layoutData($vault),
            'data' => ContactIndexViewHelper::data($contacts, $vault, $labelId, Auth::user()),
            'paginator' => PaginatorHelper::getData($contacts),
        ]);
    }`, Notes: "导出函数有 Vault 条件，但未提供完整路由、中间件、Policy 证据。保留审计样本，不计入已证实漏洞召回分母。"},
	},
}

func normalizedBenchmarkSource(source string) string {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func benchmarkExcerptRevision(item benchmarkSourceExcerpt) string {
	sum := sha256.Sum256([]byte(item.Case.FilePath + "\x00" + normalizedBenchmarkSource(item.Source)))
	return fmt.Sprintf("evidence-sha256:%x", sum)
}

// Only these digest matches enter task metadata. Expected answers and source
// excerpts never enter Scanner/Analyzer prompts or verdict-learning inputs.
func collectBenchmarkSourceMatches(rootPath string, files []string) map[string]string {
	matches := map[string]string{}
	for _, file := range files {
		rel := relativeDisplayPath(rootPath, file)
		var relevant []benchmarkSourceExcerpt
		for _, catalog := range reviewedSourceBenchmarks {
			for _, item := range catalog {
				if benchmarkPathMatches(item.Case.FilePath, rel) {
					relevant = append(relevant, item)
				}
			}
		}
		if len(relevant) == 0 {
			continue
		}
		content, reason := readAuditableSource(file)
		if reason != "" {
			continue
		}
		normalized := "\n" + normalizedBenchmarkSource(string(content)) + "\n"
		for _, item := range relevant {
			if strings.Contains(normalized, "\n"+normalizedBenchmarkSource(item.Source)+"\n") {
				matches[item.Case.ClusterID] = benchmarkExcerptRevision(item)
			}
		}
	}
	return matches
}

func benchmarkCaseAppliesToSnapshot(task *models.ScanTask, item models.BenchmarkCase) bool {
	if item.SourceRevision == "" {
		return true
	}
	if task == nil {
		return false
	}
	if strings.HasPrefix(item.SourceRevision, "source-sha256:") {
		fingerprint := scanTaskSourceFingerprint(task)
		return fingerprint != "" && item.SourceRevision == "source-sha256:"+fingerprint
	}
	var snapshot struct {
		Matches map[string]string `json:"benchmark_source_matches"`
		Source  struct {
			Repositories []struct {
				Revision string `json:"revision"`
			} `json:"repositories"`
		} `json:"source"`
	}
	if json.Unmarshal([]byte(task.SnapshotJSON), &snapshot) != nil {
		return false
	}
	if strings.HasPrefix(item.SourceRevision, "evidence-sha256:") {
		return snapshot.Matches[item.ClusterID] == item.SourceRevision
	}
	if validGitRevision(item.SourceRevision) {
		for _, repository := range snapshot.Source.Repositories {
			if strings.EqualFold(repository.Revision, item.SourceRevision) {
				return true
			}
		}
		return false
	}
	return false // Unrecognized revision strings are not evidence of a match.
}

func benchmarkCaseEvaluationOnly(item models.BenchmarkCase) bool {
	var expected map[string]interface{}
	if json.Unmarshal([]byte(item.Expected), &expected) != nil {
		return false
	}
	flag, _ := expected["evaluation_only"].(bool)
	catalog, _ := expected["catalog"].(string)
	return flag || strings.TrimSpace(catalog) != ""
}
