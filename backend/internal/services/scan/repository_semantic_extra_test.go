package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

func TestRepositorySemanticEvidenceConcurrentAndReadOnly(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{"Query.java": `class Query {
 String load(String input) { String sql = "select " + input; return sql; }
}`})
	finding := ai.FindingInput{FilePath: "Query.java", LineNumber: 2}
	before, _ := json.Marshal(x.evidenceFor(finding))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				evidence := x.evidenceFor(finding)
				raw, _ := json.Marshal(evidence)
				if string(raw) != string(before) {
					t.Error("concurrent evidence changed")
				}
				evidence.References[0].Code = "caller changed local copy"
			}
		}()
	}
	wg.Wait()
	after, _ := json.Marshal(x.evidenceFor(finding))
	if string(before) != string(after) {
		t.Fatal("evidence readers mutated index")
	}
}

func TestRepositorySemanticGatePolicyAndClassGuardAreContextNotProof(t *testing.T) {
	_, _, x := semanticFixture(t, map[string]string{
		"Controller.php":  `<?php namespace App; class ContactController { function show(Contact $contact) { return $contact; } }`,
		"Contact.php":     `<?php namespace App; class Contact extends Model { }`,
		"Permissions.php": `<?php namespace App; class Permissions { function view($user,$contact) { return $user->id == $contact->user_id; } }`,
		"Provider.php":    `<?php namespace App; Gate::policy(Contact::class,Permissions::class); Gate::before(function($user) { return $user->is_admin ? true : null; });`,
		"Service.java": `@PreAuthorize("hasRole('ADMIN')") class Service {
 String load(String input) { return input; }
}`,
	})
	evidence := x.evidenceFor(ai.FindingInput{FilePath: "Controller.php", LineNumber: 1})
	if evidence == nil {
		t.Fatal("missing PHP evidence")
	}
	kinds := map[string]bool{}
	for _, ref := range evidence.References {
		kinds[ref.Kind] = true
	}
	if !kinds["policy_registration"] || !kinds["gate_before_registration"] || !kinds["available_policy"] {
		t.Fatalf("missing explicit authorization context: %v", kinds)
	}
	evidence = x.evidenceFor(ai.FindingInput{FilePath: "Service.java", LineNumber: 2})
	found := false
	for _, ref := range evidence.References {
		if ref.Kind == "class_authorization" {
			found = true
		}
	}
	if !found {
		t.Fatal("service class authorization omitted")
	}
}

func BenchmarkRepositorySemanticEvidence(b *testing.B) {
	root := b.TempDir()
	var files []string
	for i := 0; i < 200; i++ {
		path := filepath.Join(root, fmt.Sprintf("Service%d.java", i))
		code := fmt.Sprintf("class Service%d {\n String load(String input) { String sql = input; return sql; }\n}", i)
		if err := os.WriteFile(path, []byte(code), 0600); err != nil {
			b.Fatal(err)
		}
		files = append(files, path)
	}
	x := buildRepositorySemanticIndex(context.Background(), root, files)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if x.evidenceFor(ai.FindingInput{FilePath: fmt.Sprintf("Service%d.java", i%200), LineNumber: 2}) == nil {
			b.Fatal("missing evidence")
		}
	}
}
