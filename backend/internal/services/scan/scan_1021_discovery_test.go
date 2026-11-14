package scan

import (
	"context"
	"fmt"
	"github.com/aicr/platform/internal/services/ai"
	"strings"
	"testing"
)

func TestScan1021DiscoveryReturnsActualDeclarationsAndSchema(t *testing.T) {
	root, files, index := semanticFixture(t, map[string]string{
		"erp/src/Security.java":                            "class Security {\n void checkOwner() { verify(); }\n}",
		"erp/src/Controller.java":                          "class Controller {\n void run() { security.checkOwner(); }\n}",
		"erp/database/migrations/2020_create_contacts.php": "<?php\nSchema::create('contacts', function ($table) {\n $table->unique('email');\n});",
		"other/src/Security.java":                          "class Security {\n void checkOwner() { allow(); }\n}",
	})
	r := newRepositoryEvidenceResolver(root, files, index)
	for _, q := range []ai.EvidenceRequest{
		{Kind: "search_files", FilePath: "erp/src", Symbol: "Security"},
		{Kind: "search_declarations", FilePath: "erp/src", Symbol: "checkOwner"},
		{Kind: "search_schema", FilePath: "erp/database", Symbol: "contacts_table"},
	} {
		out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{q})
		if out.Complete || len(out.References) != 0 || len(out.RequestStatuses) != 1 || out.RequestStatuses[0].Status != "inventoried" || len(out.RequestStatuses[0].Targets) == 0 {
			t.Fatalf("discovery was not explicit navigation: %+v", out)
		}
		for _, target := range out.RequestStatuses[0].Targets {
			if !strings.HasPrefix(target.FilePath, "erp/") {
				t.Fatal("scope expanded")
			}
			source := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{target})
			if len(source.References) == 0 {
				t.Fatalf("actual target could not be loaded: %+v %+v", target, source)
			}
		}
	}
	absent := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "search_files", FilePath: "erp/src", Symbol: "WebSecurityConfig"}})
	if absent.Complete || absent.RequestStatuses[0].Status != "not_found" {
		t.Fatal("absent invented file became evidence")
	}
	callers := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "callers", Symbol: "checkOwner", FilePath: "erp/src/Security.java"}})
	if len(callers.References) == 0 {
		t.Fatal("structured callers did not retrieve uses")
	}
}
func TestScan1021DiscoveryLimitsAndNegativeReasonCodes(t *testing.T) {
	sources := map[string]string{}
	for i := 0; i < 30; i++ {
		sources[fmt.Sprintf("src/Service%d.java", i)] = "class Service {}"
	}
	root, files, index := semanticFixture(t, sources)
	r := newRepositoryEvidenceResolver(root, files, index)
	out := r.resolve(context.Background(), ai.FindingInput{}, []ai.EvidenceRequest{{Kind: "search_files", FilePath: "src"}})
	if out.Complete || len(out.RequestStatuses[0].Targets) != 24 || !strings.Contains(strings.Join(out.Missing, " "), "inventory_partial") {
		t.Fatal("inventory silently truncated")
	}
	status := describeLookupRequest(ai.EvidenceRequest{}, ai.EvidenceLookupResult{Missing: []string{"local_lookup_unresolved:cancelledService:partialWindow.java"}})
	if status.Status != "not_found" {
		t.Fatalf("path text contaminated reason code: %+v", status)
	}
}
