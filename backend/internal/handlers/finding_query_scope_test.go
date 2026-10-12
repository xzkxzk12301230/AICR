package handlers

import (
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestFindingVisibilityScopeKeepsOpenInsideFormalBoundary(t *testing.T) {
	predicate := formalFindingPredicate("findings")
	for _, marker := range []string{"'license'", "'secret'", "'trufflehog'", "'gitleaks'", "'secret_proof'", "未发现对象级授权缺失"} {
		if !strings.Contains(predicate, marker) {
			t.Fatalf("deterministic class absent: %s", marker)
		}
	}
	if strings.Contains(predicate, "%!") {
		t.Fatal("malformed SQL format", predicate)
	}
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=localhost user=test dbname=test", PreferSimpleProtocol: true}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	query := applyFindingVisibilityScope(db.Table("findings"), "findings", "open", false).Find(&struct{}{})
	sql := query.Statement.SQL.String()
	if !strings.Contains(sql, "verification_status") || !strings.Contains(sql, "LOWER(COALESCE(findings.status, 'open')) =") {
		t.Fatalf("open status bypassed the formal finding boundary: %s", sql)
	}
}

func TestFindingVisibilityScopeAllowsExplicitRejectedHistory(t *testing.T) {
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=localhost user=test dbname=test", PreferSimpleProtocol: true}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	query := applyFindingVisibilityScope(db.Table("findings"), "findings", "false_positive", false).Find(&struct{}{})
	sql := query.Statement.SQL.String()
	if strings.Contains(sql, "verification_status") || !strings.Contains(sql, "LOWER(COALESCE(findings.status, 'open')) =") {
		t.Fatalf("explicit false-positive history received the formal-only predicate: %s", sql)
	}
}
