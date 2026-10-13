package scan

// Regression cases recorded on 2026-09-16 (formerly scan_19h_regression_test.go).

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aicr/platform/internal/services/ai"
)

func TestCodeSagFocusMatcherPreservesPrioritySemantics(t *testing.T) {
	paths := []string{"Root/src/Service.java", "User.php", "api/model.js", "", "one\\two.go"}
	match := newCodeSagFocusMatcher(paths)
	for _, p := range []string{"", "other.php", "src/Service.java", "service.java", "Root/src/Service.java", "x/ROOT/src/service.java", "user.php", "x/User.php", "model.js", "different/model.js", "one/two.go", "one/twogo"} {
		if match(p) != codeSagPathInFocus(p, paths) {
			t.Fatalf("focus ordering changed for %q", p)
		}
	}
}

func TestCodeSagAdaptiveBudgetHasExplicitCeiling(t *testing.T) {
	t.Setenv("AICR_CODE_SAG_TIMEOUT_SECONDS", "180")
	t.Setenv("AICR_CODE_SAG_MAX_TIMEOUT_SECONDS", "")
	if codeSagTimeoutForFiles(1000) != 3*time.Minute || codeSagTimeoutForFiles(11295) != 15*time.Minute {
		t.Fatal("budget not scaled to the full inventory")
	}
	t.Setenv("AICR_CODE_SAG_MAX_TIMEOUT_SECONDS", "300")
	if codeSagTimeoutForFiles(11295) != 5*time.Minute {
		t.Fatal("hard ceiling ignored")
	}
}

func TestEvidenceLookupRecognizesUniqueQualifiedSymbolSpelling(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{"TenantConfig.java": "class TenantConfig { public void paginationInterceptor() {} }"})
	r := newRepositoryEvidenceResolver(root, paths, x)
	for _, symbol := range []string{"TenantConfig#paginationInterceptor", "tenantconfig#paginationinterceptor"} {
		got := r.resolve(context.Background(), ai.FindingInput{FilePath: "TenantConfig.java", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "service_callee", Symbol: symbol}})
		if !got.Complete || len(got.References) == 0 {
			t.Fatalf("declared qualified symbol unresolved: %s %+v", symbol, got.Missing)
		}
	}
	q := r.canonicalEvidenceRequest(ai.EvidenceRequest{Kind: "source", FilePath: "TenantConfig.java", Symbol: "TenantConfig.java"})
	if q.Symbol != "" {
		t.Fatal("a selected filename was mistaken for a symbol")
	}
}

func TestEvidenceLookupWindowAdvancesPastAlreadyDeliveredMethods(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 30; i++ {
		files[fmt.Sprintf("Config%d.java", i)] = fmt.Sprintf("class Config%d { public void inspect() {} }", i)
	}
	root, paths, x := semanticFixture(t, files)
	r := newRepositoryEvidenceResolver(root, paths, x)
	f := ai.FindingInput{FilePath: "Config0.java", LineNumber: 1}
	q := []ai.EvidenceRequest{{Kind: "service_callee", Symbol: "inspect"}}
	first := r.resolve(context.Background(), f, q)
	if first.Complete || len(first.References) != 24 {
		t.Fatalf("fixture did not fill reference window: %+v", first)
	}
	f.EvidenceRecovery = &ai.EvidenceRecoveryTrace{}
	for _, ref := range first.References {
		f.EvidenceRecovery.Seen = append(f.EvidenceRecovery.Seen, ai.EvidenceReferenceFingerprint(ref))
	}
	second := r.resolve(context.Background(), f, q)
	if !second.Complete || len(second.References) != 6 {
		t.Fatalf("second round repeated old reference window: refs=%d missing=%v", len(second.References), second.Missing)
	}
}

func TestJSAuthRecoveryUsesMountAncestorsNotSiblingCRUD(t *testing.T) {
	root, paths, x := semanticFixture(t, map[string]string{
		"app.js":        `const router = require('./routes'); const auth = require('./auth'); app.use(auth,router);`,
		"routes.js":     `const controller = require('./controller'); router.post('/',controller.create);`,
		"controller.js": `const create = require('./create'); const list = require('./list'); module.exports={create,list};`,
		"create.js":     `module.exports = (req,res) => res.end();`,
		"list.js":       `module.exports = (req,res) => res.end();`,
		"auth.js":       `module.exports = (req,res,next) => next();`,
	})
	r := newRepositoryEvidenceResolver(root, paths, x)
	got := r.resolve(context.Background(), ai.FindingInput{FilePath: "create.js", LineNumber: 1}, []ai.EvidenceRequest{{Kind: "global_auth_config"}})
	seen := map[string]bool{}
	for _, ref := range got.References {
		seen[ref.FilePath] = true
	}
	if !seen["app.js"] || !seen["routes.js"] || !seen["auth.js"] || seen["list.js"] {
		t.Fatalf("authorization recovery selected unrelated CRUD: %+v", seen)
	}
}

func BenchmarkCodeSagFocusLookup(b *testing.B) {
	var paths []string
	for i := 0; i < 2000; i++ {
		paths = append(paths, fmt.Sprintf("module%d/src/Service%d.java", i, i))
	}
	match := newCodeSagFocusMatcher(paths)
	for _, mode := range []string{"indexed", "linear"} {
		b.Run(mode, func(b *testing.B) {
			for n := 0; n < b.N; n++ {
				for _, p := range paths {
					query := strings.ToLower(p)
					if mode == "indexed" {
						_ = match(query)
					} else {
						_ = codeSagPathInFocus(query, paths)
					}
				}
			}
		})
	}
}
