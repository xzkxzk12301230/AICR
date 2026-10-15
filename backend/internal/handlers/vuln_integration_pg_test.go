package handlers

// End-to-end checks of the vulnerability-management integration against a
// real PostgreSQL. They run only when AICR_TEST_DATABASE_URL is set, e.g.
//   AICR_TEST_DATABASE_URL='postgres://postgres@localhost:5432/aicr_test?sslmode=disable' go test ./internal/handlers -run PG
// Each test works in its own schema, which is dropped afterwards.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/findingtrack"
	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type integrationFixture struct {
	t        *testing.T
	db       *gorm.DB
	h        *Handler
	router   *gin.Engine
	owner    models.User
	other    models.User
	projectA models.Project
	projectB models.Project
}

func newIntegrationFixture(t *testing.T) *integrationFixture {
	t.Helper()
	dsn := os.Getenv("AICR_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AICR_TEST_DATABASE_URL to run the PostgreSQL integration tests")
	}
	quiet := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	admin, err := gorm.Open(postgres.Open(dsn), quiet)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	schema := fmt.Sprintf("it_%d", time.Now().UnixNano())
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatalf("create schema: %v", err)
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	db, err := gorm.Open(postgres.Open(dsn+separator+"search_path="+schema), quiet)
	if err != nil {
		t.Fatalf("connect schema: %v", err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	previousConfig := config.Config
	if config.Config == nil {
		config.Config = &config.AppConfig{JWTSecret: "integration-test-secret"}
	}
	previousAllowed := callbackAddressAllowed
	callbackAddressAllowed = func(net.IP) bool { return true }
	t.Cleanup(func() {
		callbackAddressAllowed = previousAllowed
		config.Config = previousConfig
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		if sqlDB, err := admin.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	gin.SetMode(gin.TestMode)
	f := &integrationFixture{t: t, db: db, h: &Handler{DB: db}}
	f.router = gin.New()
	f.h.registerCICDRoutes(f.router.Group("/api/v1/cicd"))
	f.owner = models.User{Email: "zhangsan@example.com", Username: "zhangsan", Role: models.RoleMember, IsActive: true}
	f.other = models.User{Email: "lisi@example.com", Username: "lisi", Role: models.RoleMember, IsActive: true}
	f.mustCreate(&f.owner)
	f.mustCreate(&f.other)
	f.projectA = models.Project{Name: "app", RepoType: "git", RepoURL: "https://bot:pw@git.example.com/team/app.git", RepoBranch: "main", OwnerID: f.owner.ID}
	f.projectB = models.Project{Name: "other", RepoType: "upload", RepoBranch: "main", OwnerID: f.other.ID}
	f.mustCreate(&f.projectA)
	f.mustCreate(&f.projectB)
	return f
}

func (f *integrationFixture) mustCreate(value interface{}) {
	f.t.Helper()
	if err := f.db.Create(value).Error; err != nil {
		f.t.Fatalf("create %T: %v", value, err)
	}
}

func (f *integrationFixture) token(user models.User, scopes []string, projectIDs ...string) string {
	f.t.Helper()
	plain := generateAPIToken()
	scopesRaw, _ := json.Marshal(scopes)
	if projectIDs == nil {
		projectIDs = []string{}
	}
	projectsRaw, _ := json.Marshal(projectIDs)
	token := models.APIToken{UserID: user.ID, Name: "vm", TokenHash: hashToken(plain), TokenPrefix: plain[:12], Scopes: string(scopesRaw), ProjectIDs: string(projectsRaw), IsActive: true}
	f.mustCreate(&token)
	f.db.Model(&token).UpdateColumn("lineage_id", token.ID)
	return plain
}

func (f *integrationFixture) scan(project models.Project, status, scanType, source string, createdAt time.Time) models.ScanTask {
	f.t.Helper()
	completed := createdAt.Add(time.Minute)
	task := models.ScanTask{ProjectID: project.ID, UserID: project.OwnerID, Status: status, ScanType: scanType, Config: "{}", TriggerSource: source, Branch: "main", CommitSHA: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"}
	task.CreatedAt = createdAt
	if status != "running" && status != "pending" {
		task.CompletedAt = &completed
	}
	f.mustCreate(&task)
	return task
}

func (f *integrationFixture) finding(task models.ScanTask, path string, line int, snippet, rule string) models.Finding {
	f.t.Helper()
	finding := models.Finding{
		ScanTaskID: task.ID, ProjectID: task.ProjectID, FilePath: path, LineNumber: line, EndLine: line + 2,
		Severity: "high", Scanner: "semgrep", MatchedRuleCode: rule, CWE: "CWE-89", Title: "SQL 注入",
		Description: "用户输入未经参数化，直接拼接进 SQL 语句。", Suggestion: "使用参数化查询。",
		CodeSnippet: snippet, Status: "open", VerificationStatus: "confirmed", Confidence: 0.9,
	}
	f.mustCreate(&finding)
	return finding
}

func (f *integrationFixture) observe(task models.ScanTask) {
	f.t.Helper()
	if err := findingtrack.ObserveScan(f.db, task.ID); err != nil {
		f.t.Fatalf("observe %s: %v", task.ID, err)
	}
}

func (f *integrationFixture) reload(finding models.Finding) models.Finding {
	f.t.Helper()
	var row models.Finding
	if err := f.db.Unscoped().First(&row, "id = ?", finding.ID).Error; err != nil {
		f.t.Fatalf("reload finding: %v", err)
	}
	return row
}

func (f *integrationFixture) track(id string) models.FindingTrack {
	f.t.Helper()
	var track models.FindingTrack
	if err := f.db.First(&track, "id = ?", id).Error; err != nil {
		f.t.Fatalf("load track %s: %v", id, err)
	}
	return track
}

func (f *integrationFixture) call(method, path, token, body string) (int, map[string]interface{}) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-AICR-Token", token)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	payload := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &payload)
	return w.Code, payload
}

func items(payload map[string]interface{}) []map[string]interface{} {
	raw, _ := payload["items"].([]interface{})
	result := make([]map[string]interface{}, 0, len(raw))
	for _, item := range raw {
		if typed, ok := item.(map[string]interface{}); ok {
			result = append(result, typed)
		}
	}
	return result
}

func errorCode(payload map[string]interface{}) string {
	envelope, _ := payload["error"].(map[string]interface{})
	code, _ := envelope["code"].(string)
	return code
}

// Scenarios 4, 5 and 9 of the acceptance table, plus resolution.
func TestPGFindingIdentityLifecycle(t *testing.T) {
	f := newIntegrationFixture(t)
	base := time.Now().Add(-time.Hour)
	scan1 := f.scan(f.projectA, "completed", "full", "web", base)
	sqli1 := f.finding(scan1, "src/dao/user.go", 88, "db.Query(sql + name)", "sqli-001")
	xss1 := f.finding(scan1, "web/view.go", 10, "w.Write([]byte(input))", "xss-001")
	f.observe(scan1)
	sqli1 = f.reload(sqli1)
	if sqli1.TrackID == "" || !strings.HasPrefix(sqli1.TrackID, "fnd_") {
		t.Fatalf("scan 1 finding not tracked: %q", sqli1.TrackID)
	}

	// Scenario 5: lines inserted above, re-indented snippet.
	scan2 := f.scan(f.projectA, "completed", "full", "web", base.Add(10*time.Minute))
	sqli2 := f.finding(scan2, "./src/dao/user.go", 95, "    db.Query(sql  + name)", "sqli-001")
	f.finding(scan2, "web/view.go", 14, "w.Write([]byte(input))", "xss-001")
	f.observe(scan2)
	sqli2 = f.reload(sqli2)
	if sqli2.TrackID != sqli1.TrackID {
		t.Fatalf("finding_id changed after the code moved: %s -> %s", sqli1.TrackID, sqli2.TrackID)
	}
	track := f.track(sqli1.TrackID)
	if track.LineStart != 95 || track.FirstSeenScanID != scan1.ID || track.LastSeenScanID != scan2.ID || track.ScanID != scan2.ID {
		t.Fatalf("location/scans not refreshed: line=%d first=%s last=%s scan=%s", track.LineStart, track.FirstSeenScanID, track.LastSeenScanID, track.ScanID)
	}
	if track.Status != findingtrack.StatusConfirmed || track.Repo != "https://git.example.com/team/app.git" || track.Branch != "main" {
		t.Fatalf("unexpected track: status=%s repo=%s branch=%s", track.Status, track.Repo, track.Branch)
	}

	// Scenario 4: an analyst marks it a false positive.
	syncedAt := track.UpdatedAt
	time.Sleep(5 * time.Millisecond)
	if err := f.db.Model(&models.Finding{}).Where("id = ?", sqli2.ID).Updates(findingStatusMutation("false_positive")).Error; err != nil {
		t.Fatal(err)
	}
	if err := findingtrack.ApplyReview(f.db, []string{sqli2.ID}, findingtrack.Review{Reviewer: "zhangsan", Comment: "参数已强类型转换"}); err != nil {
		t.Fatal(err)
	}
	track = f.track(sqli1.TrackID)
	if track.Status != findingtrack.StatusFalsePositive || !track.UpdatedAt.After(syncedAt) || !track.StatusChangedAt.After(syncedAt) || track.ReviewedBy != "zhangsan" || track.ReviewComment != "参数已强类型转换" {
		t.Fatalf("false positive not recorded: %+v", track)
	}
	reader := f.token(f.owner, []string{"finding:read"})
	code, payload := f.call("GET", "/api/v1/cicd/findings?updated_since="+url.QueryEscape(syncedAt.Format(time.RFC3339Nano)), reader, "")
	if code != http.StatusOK {
		t.Fatalf("incremental findings: %d %v", code, payload)
	}
	got := items(payload)
	if len(got) != 1 || got[0]["finding_id"] != sqli1.TrackID || got[0]["status"] != "false_positive" || got[0]["review_comment"] != "参数已强类型转换" {
		t.Fatalf("updated_since did not return the re-judged finding: %v", got)
	}
	if _, ok := payload["server_time"].(string); !ok {
		t.Fatal("server_time missing")
	}

	// A later full scan without the XSS issue resolves it; the false
	// positive stays a false positive. An incremental scan resolves nothing.
	incremental := f.scan(f.projectA, "completed", "incremental", "cicd", base.Add(15*time.Minute))
	f.observe(incremental)
	xssTrack := f.reload(xss1).TrackID
	if f.track(xssTrack).Status != findingtrack.StatusConfirmed {
		t.Fatal("an incremental scan must not resolve findings")
	}
	scan3 := f.scan(f.projectA, "completed", "full", "web", base.Add(20*time.Minute))
	f.observe(scan3)
	resolved := f.track(xssTrack)
	if resolved.Status != findingtrack.StatusResolved || resolved.ScanID != scan3.ID || resolved.LastSeenScanID != scan2.ID {
		t.Fatalf("not resolved by the later full scan: status=%s scan=%s last=%s", resolved.Status, resolved.ScanID, resolved.LastSeenScanID)
	}
	if f.track(sqli1.TrackID).Status != findingtrack.StatusFalsePositive {
		t.Fatal("a false positive must not be resolved")
	}
	// Reconcile-style recomputation keeps the resolution.
	if err := findingtrack.SyncTracks(f.db, []string{xssTrack}); err != nil || f.track(xssTrack).Status != findingtrack.StatusResolved {
		t.Fatalf("resolution lost on recompute: %v", err)
	}
	// It reopens with the same finding_id when a newer scan reports it again.
	scan4 := f.scan(f.projectA, "completed", "full", "web", base.Add(30*time.Minute))
	again := f.finding(scan4, "web/view.go", 30, "w.Write([]byte(input))", "xss-001")
	f.observe(scan4)
	if f.reload(again).TrackID != xssTrack || f.track(xssTrack).Status != findingtrack.StatusConfirmed {
		t.Fatal("reappearing issue did not reopen its track")
	}

	// Scenario 9: deleting every observation leaves a tombstone.
	manual := models.Finding{ScanTaskID: scan4.ID, ProjectID: f.projectA.ID, FilePath: "src/a.go", LineNumber: 3, Severity: "low", Scanner: "manual", Title: "手工发现", Status: "open", VerificationStatus: "needs_review"}
	f.mustCreate(&manual)
	if err := findingtrack.SyncRows(f.db, []string{manual.ID}); err != nil {
		t.Fatal(err)
	}
	manual = f.reload(manual)
	if manual.TrackID == "" {
		t.Fatal("manual finding added after the scan was not tracked")
	}
	before := time.Now()
	time.Sleep(5 * time.Millisecond)
	f.db.Delete(&manual)
	if err := findingtrack.SyncTracks(f.db, []string{manual.TrackID}); err != nil {
		t.Fatal(err)
	}
	code, payload = f.call("GET", "/api/v1/cicd/findings?include_candidate=true&updated_since="+url.QueryEscape(before.Format(time.RFC3339Nano)), reader, "")
	got = items(payload)
	if code != http.StatusOK || len(got) != 1 || got[0]["finding_id"] != manual.TrackID || got[0]["deleted"] != true {
		t.Fatalf("tombstone not returned: %d %v", code, got)
	}

	// Existing per-scan endpoint keeps its fields and adds the unified ones.
	code, payload = f.call("GET", "/api/v1/cicd/scan/"+scan2.ID+"/findings?include_review=true", reader, "")
	if code != http.StatusOK {
		t.Fatalf("scan findings: %d %v", code, payload)
	}
	rows, _ := payload["findings"].([]interface{})
	matched := false
	for _, raw := range rows {
		row := raw.(map[string]interface{})
		if row["id"] == sqli2.ID {
			matched = true
		}
	}
	if matched {
		t.Fatal("false positive leaked into the formal per-scan list")
	}
	for _, raw := range rows {
		row := raw.(map[string]interface{})
		if row["file_path"] == nil || row["finding_id"] == nil || row["first_seen_scan_id"] != scan1.ID || row["line_start"] == nil || row["unified"] == nil {
			t.Fatalf("per-scan row lacks old or new fields: %v", row)
		}
	}
}

// Scenario 6: concurrent inserts and re-judgements while paging.
func TestPGIncrementalPagingNeitherLosesNorRepeats(t *testing.T) {
	f := newIntegrationFixture(t)
	base := time.Now().Add(-time.Hour)
	scan1 := f.scan(f.projectA, "completed", "full", "web", base)
	rows := []models.Finding{}
	for i := 0; i < 5; i++ {
		rows = append(rows, f.finding(scan1, fmt.Sprintf("src/f%d.go", i), 10, fmt.Sprintf("query%d(x)", i), "sqli-001"))
	}
	f.observe(scan1)
	reader := f.token(f.owner, []string{"finding:read"})
	seen := map[string]bool{}
	ids := map[string]bool{}
	cursor := ""
	for page := 0; page < 20; page++ {
		path := "/api/v1/cicd/findings?page_size=2"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		code, payload := f.call("GET", path, reader, "")
		if code != http.StatusOK {
			t.Fatalf("page %d: %d %v", page, code, payload)
		}
		for _, item := range items(payload) {
			key := fmt.Sprint(item["finding_id"], "@", item["updated_at"])
			if seen[key] {
				t.Fatalf("version returned twice: %s", key)
			}
			seen[key] = true
			ids[item["finding_id"].(string)] = true
		}
		if page == 0 {
			// Re-judge an already returned finding and add a new one.
			first := f.reload(rows[0])
			f.db.Model(&models.Finding{}).Where("id = ?", first.ID).Updates(findingStatusMutation("false_positive"))
			if err := findingtrack.ApplyReview(f.db, []string{first.ID}, findingtrack.Review{Reviewer: "zhangsan", Comment: "误报"}); err != nil {
				t.Fatal(err)
			}
			scan2 := f.scan(f.projectA, "completed", "incremental", "cicd", base.Add(time.Minute))
			for _, row := range rows {
				f.finding(scan2, row.FilePath, 12, row.CodeSnippet, "sqli-001")
			}
			f.finding(scan2, "src/new.go", 1, "queryNew(x)", "sqli-001")
			f.observe(scan2)
		}
		cursor, _ = payload["next_cursor"].(string)
		if more, _ := payload["has_more"].(bool); !more {
			break
		}
	}
	var tracks []models.FindingTrack
	f.db.Find(&tracks)
	if len(tracks) != 6 {
		t.Fatalf("expected 6 tracks, got %d", len(tracks))
	}
	for _, track := range tracks {
		if !ids[track.ID] {
			t.Fatalf("track %s never returned", track.ID)
		}
		if !seen[fmt.Sprint(track.ID, "@", findingtrack.FormatTime(track.UpdatedAt))] {
			t.Fatalf("latest version of %s not returned", track.ID)
		}
	}
}

// Scenarios 2 (listing) and 7, plus project-scoped tokens (R3, R7).
func TestPGListingsAndTokenPermissions(t *testing.T) {
	f := newIntegrationFixture(t)
	base := time.Now().Add(-time.Hour)
	webScan := f.scan(f.projectA, "completed_with_warnings", "full", "web", base)
	f.finding(webScan, "src/a.go", 1, "q(a)", "sqli-001")
	f.observe(webScan)
	running := f.scan(f.projectA, "running", "full", "api", base.Add(time.Minute))
	otherScan := f.scan(f.projectB, "completed", "full", "web", base.Add(2*time.Minute))
	f.finding(otherScan, "b.go", 1, "q(b)", "sqli-001")
	f.observe(otherScan)

	lister := f.token(f.owner, []string{"scan:list", "scan:read", "finding:read"})
	code, payload := f.call("GET", "/api/v1/cicd/scans?created_since="+url.QueryEscape(base.Add(-time.Second).Format(time.RFC3339)), lister, "")
	if code != http.StatusOK {
		t.Fatalf("scans: %d %v", code, payload)
	}
	list := items(payload)
	if len(list) != 2 {
		t.Fatalf("owner must see its two scans only, got %d: %v", len(list), list)
	}
	first := list[0]
	if first["scan_id"] != webScan.ID || first["status"] != "completed" || first["trigger_source"] != "web" || first["triggered_by"] != "zhangsan" || first["branch"] != "main" {
		t.Fatalf("scan fields: %v", first)
	}
	counts := first["counts"].(map[string]interface{})
	if counts["by_status"].(map[string]interface{})["confirmed"].(float64) != 1 {
		t.Fatalf("by_status counts: %v", counts)
	}
	code, payload = f.call("GET", "/api/v1/cicd/scans?status=running&trigger_source=api", lister, "")
	if list = items(payload); code != http.StatusOK || len(list) != 1 || list[0]["scan_id"] != running.ID {
		t.Fatalf("status/trigger filters: %d %v", code, list)
	}
	code, payload = f.call("GET", "/api/v1/cicd/scan/"+webScan.ID, lister, "")
	if code != http.StatusOK || payload["status"] != "completed_with_warnings" || payload["normalized_status"] != "completed" || payload["trigger_source"] != "web" || payload["counts"] == nil {
		t.Fatalf("existing scan status endpoint: %d %v", code, payload)
	}

	code, payload = f.call("GET", "/api/v1/cicd/projects", lister, "")
	if list = items(payload); code != http.StatusOK || len(list) != 1 || list[0]["project_id"] != f.projectA.ID || list[0]["default_branch"] != "main" {
		t.Fatalf("projects: %d %v", code, list)
	}

	// A token limited to project B (owner can see it through membership).
	f.mustCreate(&models.ProjectMember{ProjectID: f.projectB.ID, UserID: f.owner.ID, Role: "viewer", AddedBy: f.other.ID})
	scoped := f.token(f.owner, []string{"scan:list", "scan:read", "finding:read", "callback:manage"}, f.projectB.ID)
	code, payload = f.call("GET", "/api/v1/cicd/scans", scoped, "")
	if list = items(payload); code != http.StatusOK || len(list) != 1 || list[0]["scan_id"] != otherScan.ID {
		t.Fatalf("scoped scans: %d %v", code, list)
	}
	code, payload = f.call("GET", "/api/v1/cicd/findings?project_id="+f.projectA.ID, scoped, "")
	if list = items(payload); code != http.StatusOK || len(list) != 0 {
		t.Fatalf("scoped token saw another project's findings: %v", list)
	}
	if code, _ = f.call("GET", "/api/v1/cicd/scan/"+webScan.ID, scoped, ""); code != http.StatusForbidden {
		t.Fatalf("scoped token read an out-of-scope scan: %d", code)
	}
	code, payload = f.call("POST", "/api/v1/cicd/callbacks", scoped, `{"scope":"project","project_id":"`+f.projectA.ID+`","url":"http://hooks.example.com/aicr"}`)
	if code != http.StatusForbidden || errorCode(payload) != "project_forbidden" {
		t.Fatalf("scoped token registered an out-of-scope callback: %d %v", code, payload)
	}

	// Scenario 7: a read-only token cannot manage callbacks.
	code, payload = f.call("POST", "/api/v1/cicd/callbacks", lister, `{"url":"http://hooks.example.com/aicr"}`)
	if code != http.StatusForbidden || errorCode(payload) != "insufficient_scope" {
		t.Fatalf("read-only token: %d %v", code, payload)
	}
	noList := f.token(f.owner, []string{"scan:read"})
	if code, payload = f.call("GET", "/api/v1/cicd/scans", noList, ""); code != http.StatusForbidden {
		t.Fatalf("scan list without scan:list: %d %v", code, payload)
	}
	if code, payload = f.call("GET", "/api/v1/cicd/findings", "aicr_unknown", ""); code != http.StatusUnauthorized || errorCode(payload) != "invalid_token" {
		t.Fatalf("unknown token: %d %v", code, payload)
	}

	// Every call with a valid token is audited, without the token itself.
	var logs []models.AuditLog
	f.db.Where("resource = ?", "api_token").Find(&logs)
	if len(logs) < 8 {
		t.Fatalf("expected audit records for the calls, got %d", len(logs))
	}
	for _, entry := range logs {
		if strings.Contains(entry.Detail, lister) || strings.Contains(entry.Detail, scoped) {
			t.Fatal("audit log contains a plaintext token")
		}
	}
}

type recordedCallback struct {
	headers http.Header
	body    map[string]interface{}
	raw     []byte
}

type callbackReceiver struct {
	mu       sync.Mutex
	requests []recordedCallback
	respond  func(n int) int
	server   *httptest.Server
}

func newCallbackReceiver(t *testing.T) *callbackReceiver {
	receiver := &callbackReceiver{respond: func(int) int { return http.StatusOK }}
	receiver.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := map[string]interface{}{}
		_ = json.Unmarshal(raw, &body)
		receiver.mu.Lock()
		receiver.requests = append(receiver.requests, recordedCallback{headers: r.Header.Clone(), body: body, raw: raw})
		status := receiver.respond(len(receiver.requests))
		receiver.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(receiver.server.Close)
	return receiver
}

func (r *callbackReceiver) received() []recordedCallback {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedCallback(nil), r.requests...)
}

// Scenarios 1-3 and 8 for callbacks (R4, R5, R6).
func TestPGCallbacksDeliverRetryAndSign(t *testing.T) {
	f := newIntegrationFixture(t)
	receiver := newCallbackReceiver(t)
	manager := f.token(f.owner, []string{"callback:manage", "scan:read", "finding:read", "scan:list", "scan:trigger"})
	code, created := f.call("POST", "/api/v1/cicd/callbacks", manager,
		`{"name":"漏洞管理系统","scope":"token","url":"`+receiver.server.URL+`/hooks/aicr","token":"cb-token","enabled":true}`)
	if code != http.StatusCreated {
		t.Fatalf("create callback: %d %v", code, created)
	}
	callbackID := created["callback_id"].(string)
	secret := created["secret"].(string)
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("secret not returned once on creation: %v", created)
	}
	code, listed := f.call("GET", "/api/v1/cicd/callbacks", manager, "")
	if code != http.StatusOK || len(items(listed)) != 1 || items(listed)[0]["secret"] != nil {
		t.Fatalf("list callbacks: %d %v", code, listed)
	}

	// Scenario 2: a scan started on the web, with no per-scan callback.
	task := f.scan(f.projectA, "completed", "full", "web", time.Now())
	f.finding(task, "src/a.go", 1, "q(a)", "sqli-001")
	f.observe(task)
	f.h.emitScanEvent(task.ID)
	f.h.runDueCallbackJobs()
	got := receiver.received()
	if len(got) != 1 {
		t.Fatalf("expected one delivery, got %d", len(got))
	}
	request := got[0]
	if request.body["event"] != "scan.completed" || request.body["scan_id"] != task.ID || request.body["trigger_source"] != "web" || request.body["confirmed_count"].(float64) != 1 {
		t.Fatalf("event body: %v", request.body)
	}
	if request.headers.Get("X-AICR-Event-Id") != request.body["event_id"] || request.headers.Get("Authorization") != "Bearer cb-token" || request.headers.Get("X-AICR-Callback-Token") != "cb-token" {
		t.Fatalf("headers: %v", request.headers)
	}
	// Scenario 8: the signature verifies with the right secret only.
	ts, sig := request.headers.Get(callbackTimestampHeader), request.headers.Get(callbackSignatureHeader)
	if !VerifyCallbackSignature(secret, ts, sig, request.raw, time.Now()) {
		t.Fatal("signature does not verify")
	}
	if VerifyCallbackSignature("whsec_wrong_secret_value", ts, sig, request.raw, time.Now()) {
		t.Fatal("wrong secret verified")
	}
	// Emitting again sends nothing new.
	f.h.emitScanEvent(task.ID)
	f.h.runDueCallbackJobs()
	if len(receiver.received()) != 1 {
		t.Fatal("event sent twice")
	}

	// Same url and token registered per scan: one delivery, legacy marked sent.
	dual := f.scan(f.projectA, "completed", "full", "cicd", time.Now())
	if err := f.h.saveCICDCallback(dual.ID, receiver.server.URL+"/hooks/aicr", "cb-token"); err != nil {
		t.Fatal(err)
	}
	f.observe(dual)
	f.h.emitScanEvent(dual.ID)
	f.h.runDueCallbackJobs()
	if len(receiver.received()) != 2 || !f.h.cicdCallbackAlreadySent(dual.ID) {
		t.Fatalf("merged per-scan and registered callback: %d requests", len(receiver.received()))
	}
	// Scenario 1: a per-scan callback alone keeps the original body semantics.
	legacyOnly := newCallbackReceiver(t)
	warned := f.scan(f.projectA, "completed_with_warnings", "full", "cicd", time.Now())
	if err := f.h.saveCICDCallback(warned.ID, legacyOnly.server.URL, "legacy"); err != nil {
		t.Fatal(err)
	}
	f.observe(warned)
	f.h.emitScanEvent(warned.ID)
	f.h.runDueCallbackJobs()
	legacy := legacyOnly.received()
	if len(legacy) != 1 || legacy[0].body["status"] != "completed_with_warnings" || legacy[0].body["summary"] == nil || legacy[0].headers.Get(callbackSignatureHeader) != "" {
		t.Fatalf("legacy callback body: %v", legacy)
	}

	// Scenario 3: the receiver is down, then recovers; same event_id.
	receiver.mu.Lock()
	receiver.respond = func(n int) int {
		if n == 4 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}
	receiver.mu.Unlock()
	down := f.scan(f.projectA, "failed", "full", "web", time.Now())
	f.observe(down)
	f.h.emitScanEvent(down.ID)
	f.h.runDueCallbackJobs()
	var job models.CICDCallbackJob
	f.db.Joins("JOIN cicd_callback_events e ON e.id = cicd_callback_jobs.event_id").Where("e.scan_id = ?", down.ID).First(&job)
	if job.State != callbackStatePending || job.Attempts != 1 || job.NextAttemptAt == nil || job.NextAttemptAt.Sub(time.Now()) < 20*time.Second {
		t.Fatalf("first failure not scheduled for retry: %+v", job)
	}
	f.db.Model(&job).UpdateColumn("next_attempt_at", time.Now().Add(-time.Second))
	f.h.runDueCallbackJobs()
	got = receiver.received()
	if len(got) != 5 || got[3].body["event_id"] != got[4].body["event_id"] || got[4].body["event"] != "scan.failed" {
		t.Fatalf("retry: %d requests", len(got))
	}
	var attempts []models.CICDCallbackDelivery
	f.db.Where("job_id = ?", job.ID).Order("attempt").Find(&attempts)
	if len(attempts) != 2 || attempts[0].StatusCode != 503 || attempts[1].Attempt != 2 || attempts[0].FinalStatus != callbackStateSucceeded || attempts[1].FinalStatus != callbackStateSucceeded {
		t.Fatalf("delivery records: %+v", attempts)
	}

	// A 400 is a configuration error: one attempt, then failed.
	receiver.mu.Lock()
	receiver.respond = func(int) int { return http.StatusBadRequest }
	receiver.mu.Unlock()
	rejected := f.scan(f.projectA, "cancelled", "full", "web", time.Now())
	f.observe(rejected)
	f.h.emitScanEvent(rejected.ID)
	f.h.runDueCallbackJobs()
	code, payload := f.call("GET", "/api/v1/cicd/callbacks/"+callbackID+"/deliveries?status=failed", manager, "")
	failed := items(payload)
	if code != http.StatusOK || len(failed) != 1 || failed[0]["status_code"].(float64) != 400 || failed[0]["final_status"] != "failed" || failed[0]["event"] != "scan.cancelled" {
		t.Fatalf("failed delivery: %d %v", code, failed)
	}
	if len(receiver.received()) != 6 {
		t.Fatal("a 400 response must not be retried")
	}

	// Manual redelivery reuses the event_id and adds a record.
	receiver.mu.Lock()
	receiver.respond = func(int) int { return http.StatusOK }
	receiver.mu.Unlock()
	code, payload = f.call("POST", "/api/v1/cicd/deliveries/"+failed[0]["delivery_id"].(string)+"/redeliver", manager, "")
	if code != http.StatusOK || payload["succeeded"] != true {
		t.Fatalf("redeliver: %d %v", code, payload)
	}
	got = receiver.received()
	if got[len(got)-1].body["event_id"] != failed[0]["event_id"] {
		t.Fatal("redelivery changed the event_id")
	}
	var count int64
	f.db.Model(&models.CICDCallbackDelivery{}).Where("event_id = ?", failed[0]["event_id"]).Count(&count)
	if count != 2 {
		t.Fatalf("redelivery not recorded: %d", count)
	}

	// Connectivity test event.
	code, payload = f.call("POST", "/api/v1/cicd/callbacks/"+callbackID+"/test", manager, "")
	if code != http.StatusOK || payload["succeeded"] != true || receiver.received()[len(receiver.received())-1].body["event"] != "callback.test" {
		t.Fatalf("test event: %d %v", code, payload)
	}

	// Only the owning token lineage manages a callback; a rotated successor does.
	stranger := f.token(f.other, []string{"callback:manage"})
	if code, _ = f.call("PATCH", "/api/v1/cicd/callbacks/"+callbackID, stranger, `{"enabled":false}`); code != http.StatusNotFound {
		t.Fatalf("another token managed the callback: %d", code)
	}
	var owned models.APIToken
	f.db.First(&owned, "token_hash = ?", hashToken(manager))
	successorPlain := generateAPIToken()
	successor := models.APIToken{UserID: f.owner.ID, Name: "vm-2", TokenHash: hashToken(successorPlain), TokenPrefix: successorPlain[:12], Scopes: owned.Scopes, ProjectIDs: owned.ProjectIDs, LineageID: owned.LineageID, IsActive: true}
	f.mustCreate(&successor)
	code, payload = f.call("PATCH", "/api/v1/cicd/callbacks/"+callbackID, successorPlain, `{"enabled":false,"events":["scan.completed","finding.updated"]}`)
	if code != http.StatusOK || payload["enabled"] != false {
		t.Fatalf("rotated token could not manage the callback: %d %v", code, payload)
	}
	// A disabled callback receives nothing.
	before := len(receiver.received())
	quiet := f.scan(f.projectA, "completed", "full", "web", time.Now())
	f.observe(quiet)
	f.h.emitScanEvent(quiet.ID)
	f.h.runDueCallbackJobs()
	if len(receiver.received()) != before {
		t.Fatal("disabled callback was notified")
	}
	if code, _ = f.call("DELETE", "/api/v1/cicd/callbacks/"+callbackID, manager, ""); code != http.StatusOK {
		t.Fatalf("delete callback: %d", code)
	}
}

// finding.updated coalesces status changes per project.
func TestPGFindingUpdatedHint(t *testing.T) {
	f := newIntegrationFixture(t)
	receiver := newCallbackReceiver(t)
	manager := f.token(f.owner, []string{"callback:manage"})
	if code, payload := f.call("POST", "/api/v1/cicd/callbacks", manager, `{"url":"`+receiver.server.URL+`","events":["finding.updated"]}`); code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, payload)
	}
	task := f.scan(f.projectA, "completed", "full", "web", time.Now().Add(-time.Hour))
	a := f.finding(task, "src/a.go", 1, "q(a)", "sqli-001")
	f.finding(task, "src/b.go", 1, "q(b)", "sqli-001")
	f.observe(task)
	f.h.emitFindingUpdatedEvents() // sets the watermark; new tracks are not re-judgements
	f.h.runDueCallbackJobs()
	if len(receiver.received()) != 0 {
		t.Fatal("first appearance reported as finding.updated")
	}
	f.db.Model(&models.Finding{}).Where("id = ?", a.ID).Updates(findingStatusMutation("false_positive"))
	if err := findingtrack.ApplyReview(f.db, []string{a.ID}, findingtrack.Review{Reviewer: "zhangsan", Comment: "误报"}); err != nil {
		t.Fatal(err)
	}
	f.h.emitFindingUpdatedEvents()
	f.h.runDueCallbackJobs()
	got := receiver.received()
	if len(got) != 1 || got[0].body["event"] != "finding.updated" || got[0].body["count"].(float64) != 1 {
		t.Fatalf("finding.updated: %v", got)
	}
	ids := got[0].body["finding_ids"].([]interface{})
	if len(ids) != 1 || ids[0] != f.reload(a).TrackID {
		t.Fatalf("finding ids: %v", ids)
	}
}

// Background maintenance: history backfill, edits made by other code paths,
// deletions of whole scans, and events for scans the completion hook missed.
func TestPGBackgroundMaintenance(t *testing.T) {
	f := newIntegrationFixture(t)
	old := f.scan(f.projectA, "completed", "full", "web", time.Now().Add(-48*time.Hour))
	row := f.finding(old, "src/a.go", 1, "q(a)", "sqli-001")
	if processed := findingtrack.Backfill(f.db, 0); processed != 1 {
		t.Fatalf("backfill processed %d scans", processed)
	}
	row = f.reload(row)
	if row.TrackID == "" {
		t.Fatal("historical scan not backfilled")
	}

	// Another code path edits the row; Reconcile picks it up.
	findingtrack.Reconcile(f.db) // establishes the watermark
	time.Sleep(10 * time.Millisecond)
	f.db.Model(&models.Finding{}).Where("id = ?", row.ID).Updates(map[string]interface{}{"severity": "critical"})
	findingtrack.Reconcile(f.db)
	if track := f.track(row.TrackID); track.Severity != "critical" {
		t.Fatalf("reconcile missed the edit: %s", track.Severity)
	}

	// Deleting the scan tombstones the track; restoring it revives the track.
	f.db.Delete(&models.ScanTask{}, "id = ?", old.ID)
	findingtrack.SweepOrphans(f.db)
	if track := f.track(row.TrackID); !track.Deleted || track.TombstonedAt == nil {
		t.Fatal("orphaned track not tombstoned")
	}
	f.db.Unscoped().Model(&models.ScanTask{}).Where("id = ?", old.ID).Update("deleted_at", nil)
	findingtrack.SweepOrphans(f.db)
	if track := f.track(row.TrackID); track.Deleted {
		t.Fatal("restored track not revived")
	}

	// Scans finished before activation are skipped; later ones are emitted
	// even when no completion hook ran (a queued scan cancelled).
	receiver := newCallbackReceiver(t)
	manager := f.token(f.owner, []string{"callback:manage"})
	if code, payload := f.call("POST", "/api/v1/cicd/callbacks", manager, `{"url":"`+receiver.server.URL+`"}`); code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, payload)
	}
	f.h.ensureCallbackActivation()
	time.Sleep(10 * time.Millisecond)
	cancelled := f.scan(f.projectA, "cancelled", "full", "web", time.Now())
	f.observe(cancelled)
	f.h.sweepScanEvents()
	f.h.runDueCallbackJobs()
	got := receiver.received()
	if len(got) != 1 || got[0].body["scan_id"] != cancelled.ID || got[0].body["event"] != "scan.cancelled" {
		t.Fatalf("sweep: %v", got)
	}
	var skipped models.ScanTask
	f.db.First(&skipped, "id = ?", old.ID)
	if skipped.EventsEmittedAt == nil {
		t.Fatal("pre-activation scan not marked as handled")
	}
}

// The incremental API serves a 500-item page well within 2 seconds.
func TestPGIncrementalPagePerformance(t *testing.T) {
	f := newIntegrationFixture(t)
	task := f.scan(f.projectA, "completed", "full", "web", time.Now().Add(-time.Hour))
	now := time.Now()
	tracks := make([]models.FindingTrack, 0, 3000)
	for i := 0; i < 3000; i++ {
		tracks = append(tracks, models.FindingTrack{
			ID: findingtrack.NewTrackID(), ProjectID: f.projectA.ID, Branch: "main", Fingerprint: fmt.Sprintf("sha256:%064d", i),
			RuleID: "sqli-001", Repo: "team/app", CommitSHA: task.CommitSHA, ScanID: task.ID, FirstSeenScanID: task.ID, LastSeenScanID: task.ID,
			FilePath: fmt.Sprintf("src/f%d.go", i), LineStart: 10, LineEnd: 12, CWE: `["CWE-89"]`, Title: "SQL 注入",
			Description: strings.Repeat("描述", 200), CodeSnippet: strings.Repeat("db.Query(sql + name)\n", 10), Severity: "high",
			Confidence: "high", Status: findingtrack.StatusConfirmed, StatusSource: findingtrack.SourceScan, StatusChangedAt: now,
			CreatedAt: now, UpdatedAt: now.Add(time.Duration(i) * time.Microsecond), Extra: "{}",
		})
	}
	if err := f.db.CreateInBatches(&tracks, 500).Error; err != nil {
		t.Fatal(err)
	}
	reader := f.token(f.owner, []string{"finding:read"})
	started := time.Now()
	code, payload := f.call("GET", "/api/v1/cicd/findings?page_size=500&cursor="+url.QueryEscape(encodeCursor(now.Add(1000*time.Microsecond), "fnd_0")), reader, "")
	elapsed := time.Since(started)
	if code != http.StatusOK || len(items(payload)) != 500 || payload["has_more"] != true {
		t.Fatalf("page: %d items=%d", code, len(items(payload)))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("500-item page took %s", elapsed)
	}
	t.Logf("500-item page in %s", elapsed)
}
