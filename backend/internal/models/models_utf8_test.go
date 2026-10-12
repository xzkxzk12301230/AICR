package models

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFindingHooksNormalizeInvalidUTF8AndJSON(t *testing.T) {
	finding := Finding{
		Title:        "中文"[:4] + "...",
		Description:  "evidence\x00\xe8...",
		ChainNodes:   `[{"name":"broken\u0000value"}]`,
		EvidenceJSON: `not-json`,
	}
	if err := finding.BeforeSave(nil); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"title": finding.Title, "description": finding.Description,
		"chain_nodes": finding.ChainNodes, "evidence_json": finding.EvidenceJSON,
	} {
		if !utf8.ValidString(value) {
			t.Fatalf("%s remains invalid UTF-8: %q", name, value)
		}
	}
	if finding.ChainNodes == "[]" || !strings.Contains(finding.ChainNodes, "brokenvalue") {
		t.Fatalf("valid JSON structure was not retained after NUL repair: %q", finding.ChainNodes)
	}
	if finding.EvidenceJSON != "{}" {
		t.Fatalf("invalid evidence JSON = %q, want {}", finding.EvidenceJSON)
	}
	if strings.ContainsRune(finding.Description, '\x00') || strings.Contains(finding.ChainNodes, `\u0000`) {
		t.Fatalf("PostgreSQL-incompatible NUL remained: description=%q chain_nodes=%q", finding.Description, finding.ChainNodes)
	}
}

func TestAgentPersistenceHooksRemovePostgresUnsupportedNUL(t *testing.T) {
	event := AgentEvent{
		Message:      "before\x00after",
		MetadataJSON: `{"source":"before\u0000after"}`,
	}
	if err := event.BeforeSave(nil); err != nil {
		t.Fatal(err)
	}
	checkpoint := AgentCheckpoint{
		StateJSON: `{"snapshot":[{"code":"before\u0000after"}]}`,
	}
	if err := checkpoint.BeforeSave(nil); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"event_message":       event.Message,
		"event_metadata_json": event.MetadataJSON,
		"checkpoint_json":     checkpoint.StateJSON,
	} {
		if strings.ContainsRune(value, '\x00') || strings.Contains(value, `\u0000`) {
			t.Fatalf("%s still contains a PostgreSQL-incompatible NUL: %q", name, value)
		}
	}
	if !strings.Contains(event.MetadataJSON, "beforeafter") || !strings.Contains(checkpoint.StateJSON, "beforeafter") {
		t.Fatalf("JSON content was not retained after NUL removal: event=%q checkpoint=%q", event.MetadataJSON, checkpoint.StateJSON)
	}
}

func TestFindingReviewKnowledgeHookNormalizesText(t *testing.T) {
	record := FindingReviewKnowledge{Content: "审核"[:4] + "...", EvidenceJSON: `{"ok":true}`}
	if err := record.BeforeSave(nil); err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(record.Content) || record.Scope != "finding" || record.Source != "manual_review" {
		t.Fatalf("knowledge record was not normalized: %#v", record)
	}
}

func TestFindingReviewKnowledgeCWEColumnMatchesFindingCapacity(t *testing.T) {
	findingField, ok := reflect.TypeOf(Finding{}).FieldByName("CWE")
	if !ok {
		t.Fatal("Finding.CWE field is missing")
	}
	knowledgeField, ok := reflect.TypeOf(FindingReviewKnowledge{}).FieldByName("CWE")
	if !ok {
		t.Fatal("FindingReviewKnowledge.CWE field is missing")
	}
	if knowledgeField.Tag.Get("gorm") != findingField.Tag.Get("gorm") || !strings.Contains(knowledgeField.Tag.Get("gorm"), "size:200") {
		t.Fatalf("AuditInfo CWE capacity %q does not match finding capacity %q", knowledgeField.Tag.Get("gorm"), findingField.Tag.Get("gorm"))
	}
}

func TestFindingCVSSVectorIsBoundedBeforePersistence(t *testing.T) {
	finding := Finding{CVSSVector: strings.Repeat("向", 700)}
	if err := finding.BeforeSave(nil); err != nil {
		t.Fatal(err)
	}
	if got := len([]rune(finding.CVSSVector)); got != 500 {
		t.Fatalf("CVSS vector length = %d, want 500", got)
	}
}
