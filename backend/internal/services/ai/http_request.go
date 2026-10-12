package ai

import (
	"context"
	"io"
	"net/http"
)

const llmUserAgent = "AICR-Client/1.0"

// All provider requests (including streaming, probes and embeddings) share
// the same client identity without changing the process-wide HTTP transport.
func newLLMRequest(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", llmUserAgent)
	return req, nil
}
