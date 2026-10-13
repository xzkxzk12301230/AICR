package scan

// Regression cases recorded on 2026-10-13 (formerly entry_slices_1013_test.go).

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

func TestEntrySlicesFollowHandlersIntoCallees(t *testing.T) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"src/main/java/app/UserController.java": `package app;

@RestController
public class UserController {
  private UserService userService;

  @GetMapping("/users")
  public List<User> search(@RequestParam String name) {
    return userService.find(name);
  }
}
`,
		"src/main/java/app/UserService.java": `package app;

public class UserService {
  private JdbcTemplate jdbcTemplate;

  public List<User> find(String name) {
    return jdbcTemplate.queryForList("select * from users where name = '" + name + "'");
  }
}
`,
		"web/routes.js":  "const express = require('express')\nconst router = express.Router()\nrouter.get('/orders', listOrders)\nrouter.post('/echo', (req, res) => {\n  res.send(req.body.text)\n})\nmodule.exports = router\n",
		"web/orders.js":  "function listOrders(req, res) {\n  const rows = loadOrders(req.query.user)\n  res.json(rows)\n}\nfunction loadOrders(user) {\n  return db.query('select * from orders where owner = ' + user)\n}\n",
		"api/app.py":     "@app.route('/items')\ndef items():\n    return fetch_items(request.args['q'])\n\ndef fetch_items(q):\n    return cursor.execute(\"select * from items where q = '%s'\" % q)\n",
		"svc/main.go":    "package main\n\nfunc routes(r *gin.Engine) {\n\tr.GET(\"/ping\", ping)\n}\n\nfunc ping(c *gin.Context) {\n\tc.String(200, c.Query(\"x\"))\n}\n",
		"test/a_test.js": "router.get('/ignored', handler)\n",
	})
	index := buildRepositorySemanticIndex(context.Background(), root, files)
	slices, reachable, report := buildEntrySlices(root, files, index, ai.DefenseProfile{})
	if report.Entries < 5 || report.Sliced != len(slices) || report.Unresolved != 0 {
		t.Fatalf("report=%+v", report)
	}
	joined := strings.Join(slices, "\n=====\n")
	for _, want := range []string{
		"Line src/main/java/app/UserService.java:7 |",          // Spring handler -> service method via the semantic index
		"Line web/orders.js:6 |",                               // named Express handler -> callee (depth 2)
		"Line web/routes.js:5 |       res.send(req.body.text)", // inline handler
		"Line api/app.py:6 |",                                  // Flask route -> helper
		"Line svc/main.go:8 |",                                 // gin handler reference
	} {
		if !strings.Contains(joined, strings.TrimSpace(strings.SplitN(want, "|", 2)[0])) {
			t.Fatalf("slice content missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "/ignored") {
		t.Fatal("test files are not entry points")
	}
	for _, slice := range slices {
		if !isEntrySliceInput(slice) || strings.HasPrefix(slice, "File:") {
			t.Fatal("slices must not look like single-file chunks to the confirmer")
		}
	}
	if !reachable["src/main/java/app/userservice.java"] && !reachable[normalizedAIAgentPath("src/main/java/app/UserService.java")] {
		t.Fatalf("callee files are entry-reachable: %v", reachable)
	}
	if len(report.SliceFingerprint) != len(slices) || report.SliceFingerprint[0] != ai.ScannerInputFingerprint(slices[0]) {
		t.Fatal("slice fingerprints must match scanner checkpoint fingerprints")
	}
}

func TestEntrySliceBudgetAndReachablePriority(t *testing.T) {
	root := t.TempDir()
	files := writeTree(t, root, map[string]string{
		"web/a.js": "router.get('/a', (req, res) => { res.send(req.query.a) })\n",
		"web/b.js": "router.get('/b', (req, res) => { res.send(req.query.b) })\n",
		"lib/x.js": "function unused() { return 1 }\n",
	})
	t.Setenv("AI_AGENT_ENTRY_SLICE_BUDGET_MB", "0")
	slices, _, report := buildEntrySlices(root, files, nil, ai.DefenseProfile{})
	if len(slices) != 0 || report.SkippedBudget != report.Entries {
		t.Fatalf("a zero budget packs nothing and reports every skip: %+v", report)
	}
	ordered := prioritizeReachableSourceFiles(root, files, map[string]bool{normalizedAIAgentPath("web/b.js"): true})
	if relativeDisplayPath(root, ordered[0]) != "web/b.js" {
		t.Fatalf("entry-reachable files are read first: %v", ordered)
	}
	if !scanEntrySlicesEnabled(&models.ScanTask{Config: `{}`}) || scanEntrySlicesEnabled(&models.ScanTask{Config: `{"entry_slices":false}`}) {
		t.Fatal("entry slices are on by default and can be disabled per task")
	}
}

func TestCoverageContinuationPlanning(t *testing.T) {
	task := &models.ScanTask{Base: models.Base{ID: "parent"}, Config: `{"dimensions":["security"],"source_revisions":{"main":"abc"},"changed_files":["old"]}`}
	files := continuationFiles([]string{"a.java", "b.java", "c.java"}, map[string]string{"a.java": "aggregate_byte_budget", "b.java": "unreadable", "c.java": "stage_interrupted"})
	if len(files) != 2 {
		t.Fatalf("only budget/deadline-limited files continue: %v", files)
	}
	config, decision := planCoverageContinuation(task, files, true, false, false)
	if !decision.Scheduled || config["continuation_of"] != "parent" || config["continuation_depth"] != 1 || config["source_revisions"] == nil {
		t.Fatalf("continuation must keep the pinned revision and link the parent: %+v %+v", config, decision)
	}
	if changed := config["changed_files"].([]string); len(changed) != 2 {
		t.Fatalf("continuation scans exactly the uncovered files: %v", changed)
	}
	for _, tc := range []struct {
		task                   *models.ScanTask
		remote, deleted, multi bool
		reason                 string
	}{
		{&models.ScanTask{Config: `{"auto_continue_uncovered":false}`}, true, false, false, "disabled_by_task_config"},
		{&models.ScanTask{Config: `{"continuation_depth":3}`}, true, false, false, "continuation_depth_limit"},
		{&models.ScanTask{Config: `{}`}, false, true, false, "uploaded_source_deleted_after_scan"},
		{&models.ScanTask{Config: `{}`}, true, false, true, "multi_repository_project_requires_manual_rescan"},
	} {
		if _, decision := planCoverageContinuation(tc.task, files, tc.remote, tc.deleted, tc.multi); decision.Scheduled || decision.Reason != tc.reason {
			t.Fatalf("expected %s, got %+v", tc.reason, decision)
		}
	}
}
