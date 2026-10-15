package handlers

import (
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestCallbackSignatureVerification(t *testing.T) {
	body := []byte(`{"event_id":"evt_1"}`)
	now := time.Unix(1_760_000_000, 0)
	signature := signCallback("right-secret-value", now.Unix(), body)
	ts := "1760000000"
	if !VerifyCallbackSignature("right-secret-value", ts, signature, body, now) {
		t.Fatal("valid signature rejected")
	}
	if VerifyCallbackSignature("wrong-secret-value", ts, signature, body, now) {
		t.Fatal("wrong secret accepted")
	}
	if VerifyCallbackSignature("right-secret-value", ts, signature, []byte(`{"event_id":"evt_2"}`), now) {
		t.Fatal("tampered body accepted")
	}
	if VerifyCallbackSignature("right-secret-value", ts, signature, body, now.Add(10*time.Minute)) {
		t.Fatal("10-minute-old timestamp accepted")
	}
}

func TestTokenRateLimiterWindow(t *testing.T) {
	limiter := &tokenRateLimiter{windows: map[string]*rateWindow{}}
	start := time.Unix(1_760_000_000, 0)
	for i := 0; i < 60; i++ {
		if ok, _, _ := limiter.allow("k", 60, start.Add(time.Duration(i)*time.Second/2)); !ok {
			t.Fatalf("request %d rejected below the limit", i+1)
		}
	}
	ok, remaining, reset := limiter.allow("k", 60, start.Add(40*time.Second))
	if ok || remaining != 0 || reset != 20 {
		t.Fatalf("61st request: ok=%v remaining=%d reset=%d", ok, remaining, reset)
	}
	if ok, _, _ := limiter.allow("other", 60, start.Add(40*time.Second)); !ok {
		t.Fatal("limit leaked across tokens")
	}
	if ok, _, _ := limiter.allow("k", 60, start.Add(61*time.Second)); !ok {
		t.Fatal("window did not reset")
	}
}

func TestCursorRoundTrip(t *testing.T) {
	at := time.Date(2026, 10, 15, 11, 3, 0, 123456000, time.FixedZone("CST", 8*3600))
	cursor := encodeCursor(at, "fnd_b20e77")
	gotAt, gotID, err := decodeCursor(cursor)
	if err != nil || !gotAt.Equal(at) || gotID != "fnd_b20e77" {
		t.Fatalf("round trip: %v %v %v", gotAt, gotID, err)
	}
	if _, _, err := decodeCursor("not-a-cursor"); err == nil {
		t.Fatal("garbage cursor accepted")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Unix(1_760_000_000, 0)
	if got := parseRetryAfter("120", now); got != 2*time.Minute {
		t.Fatalf("seconds: %v", got)
	}
	if got := parseRetryAfter(now.Add(90*time.Second).UTC().Format(http.TimeFormat), now); got != 90*time.Second {
		t.Fatalf("http date: %v", got)
	}
	if got := parseRetryAfter("999999", now); got != callbackMaxRetryAfter {
		t.Fatalf("cap: %v", got)
	}
	if got := parseRetryAfter("", now); got != 0 {
		t.Fatalf("empty: %v", got)
	}
}

func TestLegacyScanBodyRestoresRawStatus(t *testing.T) {
	body := legacyScanBody([]byte(`{"status":"completed","raw_status":"completed_with_warnings","scan_id":"s"}`))
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil || payload["status"] != "completed_with_warnings" || payload["scan_id"] != "s" {
		t.Fatalf("legacy body: %s", body)
	}
}

func TestNormalizeScanStatus(t *testing.T) {
	cases := map[string]string{
		"pending": "queued", "running": "running", "paused": "running",
		"completed": "completed", "completed_with_warnings": "completed",
		"failed": "failed", "cancelled": "cancelled",
	}
	for raw, want := range cases {
		if got := normalizeScanStatus(raw); got != want {
			t.Fatalf("%s -> %s, want %s", raw, got, want)
		}
	}
}

func TestNewAPITokenScopesAreOptIn(t *testing.T) {
	defaults := normalizeAPITokenScopes(nil)
	for _, scope := range defaults {
		if scope == scopeScanList || scope == scopeCallbackManage {
			t.Fatalf("new scope %s granted by default", scope)
		}
	}
	got := normalizeAPITokenScopes([]string{"scan:list", "callback:manage", "bogus"})
	if len(got) != 2 || got[0] != scopeScanList || got[1] != scopeCallbackManage {
		t.Fatalf("explicit scopes: %v", got)
	}
}

func TestCallbackAddressRuleRejectsLoopbackAndLinkLocal(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0"} {
		if callbackAddressAllowed(net.ParseIP(ip)) {
			t.Fatalf("%s allowed", ip)
		}
	}
	for _, ip := range []string{"10.0.0.20", "192.168.1.5", "203.0.113.7"} {
		if !callbackAddressAllowed(net.ParseIP(ip)) {
			t.Fatalf("%s rejected", ip)
		}
	}
}

func TestBranchFromRefIgnoresCommitIDs(t *testing.T) {
	cases := map[string]string{"refs/heads/feature/x": "feature/x", "main": "main", "a1b2c3d": "", "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2": "", "": "", "release-2026": "release-2026"}
	for ref, want := range cases {
		if got := branchFromRef(ref); got != want {
			t.Fatalf("%q -> %q, want %q", ref, got, want)
		}
	}
}
