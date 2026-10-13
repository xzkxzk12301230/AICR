package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	summaryMarker  = "<!-- aicr-summary -->"
	findingMarker  = "<!-- aicr-finding:%s -->"
	maxInlineNotes = 30
)

var findingMarkerPattern = regexp.MustCompile(`<!-- aicr-finding:([0-9a-f]+) -->`)

func findingKey(f gateFinding) string {
	sum := sha256.Sum256([]byte(f.File + "|" + f.CWE + "|" + f.Title + "|" + f.Summary))
	return hex.EncodeToString(sum[:8])
}

func severityBadge(severity string) string {
	switch severity {
	case "critical":
		return "🔴 Critical"
	case "high":
		return "🟠 High"
	case "medium":
		return "🟡 Medium"
	case "low":
		return "🔵 Low"
	}
	return severity
}

func renderSummary(scanID string, status scanStatus, gate gateResult, server string) string {
	var b strings.Builder
	b.WriteString(summaryMarker + "\n")
	verdict := "✅ AICR quality gate passed"
	if !gate.Passed {
		verdict = "❌ AICR quality gate failed"
	}
	fmt.Fprintf(&b, "### %s\n\n%s.", verdict, gate.Reason)
	fmt.Fprintf(&b, " Policy: fail on `%s`, tiers `%s`", gate.Policy.FailOn, strings.Join(gate.Policy.Tiers, ","))
	if gate.Policy.NewOnly {
		b.WriteString(", new findings only")
	}
	b.WriteString(".\n\n")
	if gate.BaselineScanID != "" {
		fmt.Fprintf(&b, "Compared with baseline scan `%s`: %d new, %d existing, %d fixed.\n\n", short(gate.BaselineScanID), gate.Counts["baseline_new"], gate.Counts["baseline_existing"], gate.Fixed)
	}
	if len(gate.Blocking) > 0 {
		b.WriteString("| Severity | Finding | Location | Tier |\n|---|---|---|---|\n")
		for i, f := range gate.Blocking {
			if i >= 50 {
				fmt.Fprintf(&b, "| | … %d more | | |\n", len(gate.Blocking)-i)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | `%s:%d` | %s |\n", severityBadge(f.Severity), escapeTable(f.Title), f.File, f.Line, f.Tier)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Scan `%s` (%s): %d findings in total.", short(scanID), status.Status, status.Findings)
	if server != "" {
		fmt.Fprintf(&b, " Details are in AICR at %s.", server)
	}
	b.WriteString("\n")
	return b.String()
}

func renderInline(f gateFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s — %s**", severityBadge(f.Severity), f.Title)
	if f.CWE != "" {
		fmt.Fprintf(&b, " (%s)", f.CWE)
	}
	fmt.Fprintf(&b, "\n\nConfidence tier: `%s`.", f.Tier)
	if f.Summary != "" {
		b.WriteString("\n\n" + f.Summary)
	}
	b.WriteString("\n\n" + fmt.Sprintf(findingMarker, findingKey(f)))
	return b.String()
}

func escapeTable(value string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(value)
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// githubAnnotations prints workflow commands that GitHub Actions renders on
// the changed lines.
func githubAnnotations(w io.Writer, gate gateResult) {
	for _, f := range gate.Blocking {
		level := "error"
		if f.Severity == "medium" || f.Severity == "low" {
			level = "warning"
		}
		message := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(f.Title + ": " + truncate(f.Summary, 300))
		fmt.Fprintf(w, "::%s file=%s,line=%d,title=AICR %s::%s\n", level, f.File, max(f.Line, 1), f.Severity, message)
	}
}

type restClient struct {
	base   string
	header http.Header
	http   *http.Client
}

func (c *restClient) call(ctx context.Context, method, path string, body, out interface{}) (int, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.base, "/")+path, reader)
	if err != nil {
		return 0, err
	}
	for key, values := range c.header {
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if response.StatusCode >= 300 {
		return response.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, response.StatusCode, truncate(string(raw), 300))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return response.StatusCode, err
		}
	}
	return response.StatusCode, nil
}

// ---------------- GitHub ----------------

type githubContext struct {
	api, repository, token, sha, ref string
	pullNumber                       int
}

func githubFromEnvironment(pull int) (githubContext, error) {
	ctx := githubContext{
		api: firstNonEmpty(os.Getenv("GITHUB_API_URL"), "https://api.github.com"), repository: os.Getenv("GITHUB_REPOSITORY"),
		token: firstNonEmpty(os.Getenv("AICR_GITHUB_TOKEN"), os.Getenv("GITHUB_TOKEN")), sha: os.Getenv("GITHUB_SHA"), ref: os.Getenv("GITHUB_REF"), pullNumber: pull,
	}
	if ctx.pullNumber == 0 {
		ctx.pullNumber = githubPullNumber(os.Getenv("GITHUB_REF"), os.Getenv("GITHUB_EVENT_PATH"))
	}
	if ctx.repository == "" || ctx.token == "" {
		return ctx, fmt.Errorf("GITHUB_REPOSITORY and GITHUB_TOKEN (or AICR_GITHUB_TOKEN) are required")
	}
	if event := os.Getenv("GITHUB_EVENT_PATH"); event != "" {
		if head := githubPullHeadSHA(event); head != "" {
			ctx.sha = head // a pull_request run checks out the merge commit
		}
	}
	return ctx, nil
}

var pullRefPattern = regexp.MustCompile(`^refs/pull/(\d+)/`)

func githubPullNumber(ref, eventPath string) int {
	if match := pullRefPattern.FindStringSubmatch(ref); match != nil {
		number, _ := strconv.Atoi(match[1])
		return number
	}
	if eventPath == "" {
		return 0
	}
	raw, err := os.ReadFile(eventPath)
	if err != nil {
		return 0
	}
	var event struct {
		PullRequest struct {
			Number int `json:"number"`
		} `json:"pull_request"`
		Number int `json:"number"`
	}
	if json.Unmarshal(raw, &event) != nil {
		return 0
	}
	return firstPositive(event.PullRequest.Number, event.Number)
}

func githubPullHeadSHA(eventPath string) string {
	raw, err := os.ReadFile(eventPath)
	if err != nil {
		return ""
	}
	var event struct {
		PullRequest struct {
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if json.Unmarshal(raw, &event) != nil {
		return ""
	}
	return event.PullRequest.Head.SHA
}

func (g githubContext) client() *restClient {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+g.token)
	header.Set("Accept", "application/vnd.github+json")
	header.Set("X-GitHub-Api-Version", "2022-11-28")
	return &restClient{base: g.api, header: header, http: &http.Client{Timeout: 60 * time.Second}}
}

// postGitHubReview upserts the summary comment and adds inline review
// comments for blocking findings on changed files that were not already
// commented on.
func postGitHubReview(ctx context.Context, g githubContext, summary string, gate gateResult, changed map[string]bool, log io.Writer) error {
	if g.pullNumber == 0 {
		return fmt.Errorf("not a pull request run (set --pr)")
	}
	client := g.client()
	repo := "/repos/" + g.repository
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if _, err := client.call(ctx, http.MethodGet, fmt.Sprintf("%s/issues/%d/comments?per_page=100", repo, g.pullNumber), nil, &comments); err != nil {
		return err
	}
	updated := false
	for _, comment := range comments {
		if strings.Contains(comment.Body, summaryMarker) {
			if _, err := client.call(ctx, http.MethodPatch, fmt.Sprintf("%s/issues/comments/%d", repo, comment.ID), map[string]string{"body": summary}, nil); err != nil {
				return err
			}
			updated = true
			break
		}
	}
	if !updated {
		if _, err := client.call(ctx, http.MethodPost, fmt.Sprintf("%s/issues/%d/comments", repo, g.pullNumber), map[string]string{"body": summary}, nil); err != nil {
			return err
		}
	}
	existing := map[string]bool{}
	for page := 1; page <= 10; page++ {
		var reviewComments []struct {
			Body string `json:"body"`
		}
		if _, err := client.call(ctx, http.MethodGet, fmt.Sprintf("%s/pulls/%d/comments?per_page=100&page=%d", repo, g.pullNumber, page), nil, &reviewComments); err != nil {
			return err
		}
		for _, comment := range reviewComments {
			for _, match := range findingMarkerPattern.FindAllStringSubmatch(comment.Body, -1) {
				existing[match[1]] = true
			}
		}
		if len(reviewComments) < 100 {
			break
		}
	}
	type reviewComment struct {
		Path string `json:"path"`
		Line int    `json:"line"`
		Side string `json:"side"`
		Body string `json:"body"`
	}
	var inline []reviewComment
	for _, f := range gate.Blocking {
		if len(inline) >= maxInlineNotes || f.Line < 1 || (len(changed) > 0 && !changed[f.File]) || existing[findingKey(f)] {
			continue
		}
		inline = append(inline, reviewComment{Path: f.File, Line: f.Line, Side: "RIGHT", Body: renderInline(f)})
	}
	if len(inline) == 0 {
		return nil
	}
	review := map[string]interface{}{"event": "COMMENT", "body": "AICR found new security issues on lines changed by this pull request.", "comments": inline}
	if g.sha != "" {
		review["commit_id"] = g.sha
	}
	if status, err := client.call(ctx, http.MethodPost, fmt.Sprintf("%s/pulls/%d/reviews", repo, g.pullNumber), review, nil); err != nil {
		if status == http.StatusUnprocessableEntity {
			// A line outside the diff rejects the whole review; the summary
			// comment already lists every blocking finding.
			fmt.Fprintf(log, "aicr: inline review rejected by GitHub (line outside the diff); summary comment posted: %v\n", err)
			return nil
		}
		return err
	}
	return nil
}

// uploadGitHubSARIF sends the report to GitHub code scanning.
func uploadGitHubSARIF(ctx context.Context, g githubContext, sarif []byte) error {
	if g.sha == "" || g.ref == "" {
		return fmt.Errorf("GITHUB_SHA and GITHUB_REF are required for SARIF upload")
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(sarif); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	ref := g.ref
	if g.pullNumber > 0 {
		ref = fmt.Sprintf("refs/pull/%d/head", g.pullNumber)
	}
	body := map[string]string{"commit_sha": g.sha, "ref": ref, "sarif": base64.StdEncoding.EncodeToString(compressed.Bytes()), "tool_name": "AICR"}
	_, err := g.client().call(ctx, http.MethodPost, "/repos/"+g.repository+"/code-scanning/sarifs", body, nil)
	return err
}

// ---------------- GitLab ----------------

type gitlabContext struct {
	api, project, token string
	mergeRequest        int
}

func gitlabFromEnvironment(mergeRequest int) (gitlabContext, error) {
	ctx := gitlabContext{api: os.Getenv("CI_API_V4_URL"), project: os.Getenv("CI_PROJECT_ID"), token: firstNonEmpty(os.Getenv("AICR_GITLAB_TOKEN"), os.Getenv("GITLAB_TOKEN")), mergeRequest: mergeRequest}
	if ctx.mergeRequest == 0 {
		ctx.mergeRequest, _ = strconv.Atoi(os.Getenv("CI_MERGE_REQUEST_IID"))
	}
	if ctx.api == "" || ctx.project == "" || ctx.token == "" {
		return ctx, fmt.Errorf("CI_API_V4_URL, CI_PROJECT_ID and AICR_GITLAB_TOKEN (a token with api scope) are required")
	}
	if ctx.mergeRequest == 0 {
		return ctx, fmt.Errorf("not a merge request pipeline (set --mr)")
	}
	return ctx, nil
}

func (g gitlabContext) client() *restClient {
	header := http.Header{}
	header.Set("PRIVATE-TOKEN", g.token)
	return &restClient{base: g.api, header: header, http: &http.Client{Timeout: 60 * time.Second}}
}

func postGitLabReview(ctx context.Context, g gitlabContext, summary string, gate gateResult, changed map[string]bool, log io.Writer) error {
	client := g.client()
	base := fmt.Sprintf("/projects/%s/merge_requests/%d", url.PathEscape(g.project), g.mergeRequest)
	var notes []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if _, err := client.call(ctx, http.MethodGet, base+"/notes?per_page=100&sort=desc", nil, &notes); err != nil {
		return err
	}
	updated := false
	existing := map[string]bool{}
	for _, note := range notes {
		for _, match := range findingMarkerPattern.FindAllStringSubmatch(note.Body, -1) {
			existing[match[1]] = true
		}
		if !updated && strings.Contains(note.Body, summaryMarker) {
			if _, err := client.call(ctx, http.MethodPut, fmt.Sprintf("%s/notes/%d", base, note.ID), map[string]string{"body": summary}, nil); err != nil {
				return err
			}
			updated = true
		}
	}
	if !updated {
		if _, err := client.call(ctx, http.MethodPost, base+"/notes", map[string]string{"body": summary}, nil); err != nil {
			return err
		}
	}
	var request struct {
		DiffRefs struct {
			BaseSHA  string `json:"base_sha"`
			HeadSHA  string `json:"head_sha"`
			StartSHA string `json:"start_sha"`
		} `json:"diff_refs"`
	}
	if _, err := client.call(ctx, http.MethodGet, base, nil, &request); err != nil || request.DiffRefs.HeadSHA == "" {
		fmt.Fprintf(log, "aicr: merge request diff refs unavailable; summary note posted only\n")
		return nil
	}
	posted := 0
	for _, f := range gate.Blocking {
		if posted >= maxInlineNotes || f.Line < 1 || (len(changed) > 0 && !changed[f.File]) || existing[findingKey(f)] {
			continue
		}
		discussion := map[string]interface{}{
			"body": renderInline(f),
			"position": map[string]interface{}{
				"position_type": "text", "base_sha": request.DiffRefs.BaseSHA, "head_sha": request.DiffRefs.HeadSHA, "start_sha": request.DiffRefs.StartSHA,
				"new_path": f.File, "new_line": f.Line,
			},
		}
		if _, err := client.call(ctx, http.MethodPost, base+"/discussions", discussion, nil); err != nil {
			fmt.Fprintf(log, "aicr: inline note for %s:%d not posted: %v\n", f.File, f.Line, err)
			continue
		}
		posted++
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}
