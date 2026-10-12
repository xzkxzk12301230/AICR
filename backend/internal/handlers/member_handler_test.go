package handlers

import "testing"

func TestNormalizeAPITokenScopes(t *testing.T) {
	got := normalizeAPITokenScopes([]string{"scan:read", "scan:read", "invalid", "finding:read"})
	want := []string{"scan:read", "finding:read"}
	if len(got) != len(want) {
		t.Fatalf("scope count = %d, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("scope[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestParseAPITokenScopesDefaultsLegacyTokens(t *testing.T) {
	got := parseAPITokenScopes("")
	if len(got) != 4 {
		t.Fatalf("legacy token default scopes = %#v", got)
	}
}
