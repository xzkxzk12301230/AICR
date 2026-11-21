package scan

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryFactsTenantScopeFullAndPartialCoverage(t *testing.T) {
	t.Run("full coverage zero tenant identifiers or plugins", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"app/models/Contact.php":          "<?php\nclass Contact { public function findById($id) { return $this->where('id', $id)->first(); } }\n",
			"app/controllers/ContactCtrl.php": "<?php\nclass ContactCtrl { public function show($id) { return Contact::find($id); } }\n",
		})
		fact := newRepositoryEvidenceResolver(root, files, index).tenantScopeFact(context.Background())
		for _, want := range []string{"选定 2 个文件，已读取 2 个", "全部选定文件均已读取", "未发现租户", "ORM 租户插件", "0 处命中", "标识缺失本身不证明安全"} {
			if !strings.Contains(fact, want) {
				t.Fatalf("full-coverage tenant fact missing %q: %s", want, fact)
			}
		}
		if strings.Contains(fact, "不存在租户模型") {
			t.Fatalf("tenant fact must not overclaim absent model: %s", fact)
		}
	})

	t.Run("partial coverage does not claim all selected files read", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"app/models/Contact.php": "<?php\nclass Contact {}\n",
		})
		filesWithMissing := append(append([]string(nil), files...), filepath.Join(root, "app/models/Missing.php"))
		fact := newRepositoryEvidenceResolver(root, filesWithMissing, index).tenantScopeFact(context.Background())
		if !strings.Contains(fact, "选定 2 个文件，已读取 1 个") || !strings.Contains(fact, "未读取") {
			t.Fatalf("partial coverage not reported accurately: %s", fact)
		}
		if strings.Contains(fact, "全部选定文件均已读取") || strings.Contains(fact, "0 处命中") {
			t.Fatalf("partial coverage falsely claimed complete scan: %s", fact)
		}
	})

	t.Run("detects ORM tenant plugin declarations", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"src/config/MybatisConfig.java": "package config;\npublic class MybatisConfig { TenantLineInnerInterceptor interceptor; }\n",
		})
		fact := newRepositoryEvidenceResolver(root, files, index).tenantScopeFact(context.Background())
		if !strings.Contains(fact, "存在租户/组织作用域标识（共 1 处）") || !strings.Contains(fact, "TenantLineInnerInterceptor") {
			t.Fatalf("ORM tenant plugin not detected: %s", fact)
		}
	})
}

func TestRepositoryFactsArchitectureFullAndPartialCoverage(t *testing.T) {
	t.Run("full coverage Java PHP JS guidance without safety claims", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"pom.xml":                              `<project><dependencies><dependency><artifactId>mybatis-spring-boot-starter</artifactId></dependency></dependencies></project>`,
			"src/app/filter/AuthFilter.java":       "package app.filter;\npublic class AuthFilter implements Filter {}\n",
			"app/Http/Controllers/LoanCtrl.php":    "<?php\nclass LoanCtrl { public function toggle() { DB::transaction(fn() => true); } }\n",
			"app/Http/Middleware/VerifyCsrf.php":   "<?php\nclass VerifyCsrf {}\n",
			"backend/server.js":                    "const app = express(); app.use(cors());\n",
			"backend/controllers/invoiceCtrl.js":   "exports.update = async (req, res) => {};\n",
		})
		joined := strings.Join(newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background()), "\n")
		for _, want := range []string{
			"全部 1/1 个选定 Java 文件均已读取",
			"HandlerInterceptor",
			"WebMvcConfigurer",
			"@Aspect",
			"Spring Security/Shiro",
			"PlatformTransactionManager",
			"全部 2/2 个选定 PHP 源码文件均已读取",
			"TransactionMiddleware",
			"IdempotencyMiddleware",
			"全部 2/2 个选定 JS/TS 源码文件均已读取",
			"请勿重复搜索",
			"transaction_boundary",
			"idempotency",
			"不证明",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("architecture facts missing %q:\n%s", want, joined)
			}
		}
		if strings.Contains(joined, "运行时事务管理器仍需独立证据") {
			t.Fatalf("deadlocking c4ff9ea wording still present:\n%s", joined)
		}
	})

	t.Run("full coverage Java without build manifest still reports absent custom tx manager", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"src/app/OrderService.java": "package app;\npublic class OrderService { public void save() {} }\n",
		})
		joined := strings.Join(newRepositoryEvidenceResolver(root, files, index).repositoryArchitectureFacts(context.Background()), "\n")
		if !strings.Contains(joined, "PlatformTransactionManager") || !strings.Contains(joined, "请勿重复搜索") {
			t.Fatalf("Java without pom.xml missing PlatformTransactionManager guidance:\n%s", joined)
		}
	})

	t.Run("partial coverage with unreadable language file guards against full-coverage guidance", func(t *testing.T) {
		root, files, index := semanticFixture(t, map[string]string{
			"src/app/OrderService.java":         "package app;\npublic class OrderService {}\n",
			"app/Http/Controllers/LoanCtrl.php": "<?php\nclass LoanCtrl {}\n",
		})
		filesWithMissing := append(append([]string(nil), files...),
			filepath.Join(root, "src/app/Missing.java"),
			filepath.Join(root, "app/Http/Missing.php"),
		)
		joined := strings.Join(newRepositoryEvidenceResolver(root, filesWithMissing, index).repositoryArchitectureFacts(context.Background()), "\n")
		if !strings.Contains(joined, "1/2 个选定 Java") || !strings.Contains(joined, "1/2 个选定 PHP") || !strings.Contains(joined, "存在未读文件") {
			t.Fatalf("partial read coverage not reported:\n%s", joined)
		}
		if strings.Contains(joined, "请勿重复搜索") || strings.Contains(joined, "请勿重复检索") {
			t.Fatalf("partial read coverage wrongly instructed skipping searches:\n%s", joined)
		}
	})
}
