package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// aicrClient talks to the AICR CI/CD API (X-AICR-Token).
type aicrClient struct {
	server string
	token  string
	http   *http.Client
}

type triggerRequest struct {
	ProjectID    string   `json:"project_id"`
	ScanType     string   `json:"scan_type"`
	ChangedFiles []string `json:"changed_files,omitempty"`
	BaseRef      string   `json:"base_ref,omitempty"`
	HeadRef      string   `json:"head_ref,omitempty"`
	BaseSHA      string   `json:"base_sha,omitempty"`
	HeadSHA      string   `json:"head_sha,omitempty"`
}

type scanStatus struct {
	ScanID   string         `json:"scan_id"`
	Status   string         `json:"status"`
	Findings int            `json:"findings"`
	Summary  map[string]int `json:"summary"`
	Error    string         `json:"error"`
}

type gateFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Tier     string `json:"tier"`
	CWE      string `json:"cwe"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	EndLine  int    `json:"end_line"`
	Baseline string `json:"baseline"`
	Summary  string `json:"summary"`
}

type gateResult struct {
	Passed         bool           `json:"passed"`
	BaselineScanID string         `json:"baseline_scan_id"`
	Blocking       []gateFinding  `json:"blocking"`
	Counted        []gateFinding  `json:"counted"`
	Counts         map[string]int `json:"counts"`
	Fixed          int            `json:"fixed"`
	Reason         string         `json:"reason"`
	Policy         struct {
		FailOn  string   `json:"fail_on"`
		Tiers   []string `json:"tiers"`
		NewOnly bool     `json:"new_only"`
	} `json:"policy"`
}

type gateOptions struct {
	FailOn      string
	Tiers       string
	Baseline    string
	NewOnly     bool
	MaxBlocking int
}

func newAICRClient(server, token string) *aicrClient {
	return &aicrClient{server: strings.TrimRight(server, "/"), token: token, http: &http.Client{Timeout: 60 * time.Second}}
}

func (c *aicrClient) do(ctx context.Context, method, path string, body interface{}, out interface{}) (int, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.server+path, reader)
	if err != nil {
		return 0, err
	}
	request.Header.Set("X-AICR-Token", c.token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		return response.StatusCode, err
	}
	if response.StatusCode >= 400 {
		return response.StatusCode, fmt.Errorf("%s %s: HTTP %d: %s", method, path, response.StatusCode, truncate(string(raw), 300))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return response.StatusCode, fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return response.StatusCode, nil
}

func (c *aicrClient) trigger(ctx context.Context, request triggerRequest) (string, error) {
	var response struct {
		ScanID string `json:"scan_id"`
	}
	if _, err := c.do(ctx, http.MethodPost, "/api/v1/cicd/scan", request, &response); err != nil {
		return "", err
	}
	if response.ScanID == "" {
		return "", fmt.Errorf("server returned no scan_id")
	}
	return response.ScanID, nil
}

func (c *aicrClient) status(ctx context.Context, scanID string) (scanStatus, error) {
	var status scanStatus
	_, err := c.do(ctx, http.MethodGet, "/api/v1/cicd/scan/"+url.PathEscape(scanID), nil, &status)
	return status, err
}

func terminalStatus(status string) bool {
	switch status {
	case "completed", "completed_with_warnings", "failed", "cancelled":
		return true
	}
	return false
}

// wait polls until the scan finishes or the context ends.
func (c *aicrClient) wait(ctx context.Context, scanID string, interval time.Duration, progress func(scanStatus)) (scanStatus, error) {
	for {
		status, err := c.status(ctx, scanID)
		if err == nil {
			progress(status)
			if terminalStatus(status.Status) {
				return status, nil
			}
		}
		select {
		case <-ctx.Done():
			return status, fmt.Errorf("scan %s did not finish: %w", scanID, ctx.Err())
		case <-time.After(interval):
		}
	}
}

func (c *aicrClient) gate(ctx context.Context, scanID string, options gateOptions) (gateResult, error) {
	query := url.Values{}
	query.Set("fail_on", options.FailOn)
	if options.Tiers != "" {
		query.Set("tiers", options.Tiers)
	}
	if options.Baseline != "" {
		query.Set("baseline", options.Baseline)
	}
	if options.NewOnly {
		query.Set("new_only", "true")
	}
	query.Set("max_blocking", fmt.Sprint(options.MaxBlocking))
	var response struct {
		Gate gateResult `json:"gate"`
	}
	_, err := c.do(ctx, http.MethodGet, "/api/v1/cicd/scan/"+url.PathEscape(scanID)+"/gate?"+query.Encode(), nil, &response)
	return response.Gate, err
}

func (c *aicrClient) sarif(ctx context.Context, scanID string) ([]byte, error) {
	var document json.RawMessage
	if _, err := c.do(ctx, http.MethodGet, "/api/v1/cicd/scan/"+url.PathEscape(scanID)+"/sarif", nil, &document); err != nil {
		return nil, err
	}
	return document, nil
}

func truncate(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len([]rune(value)) <= limit {
		return value
	}
	return string([]rune(value)[:limit]) + "…"
}
