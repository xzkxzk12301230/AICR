package ai

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Production scans lost SSE replies in two bursts in which connections hung
// for 3-5 minutes before failing with "unexpected EOF" or "read tcp ...:
// connection timed out". The default dialer probes an idle peer every 30 s
// nine times, so a dead gateway connection was only noticed after ~5 minutes.
// LLM requests use their own transport (the process-wide default is left
// untouched) that probes sooner, and an SSE body that delivers nothing for the
// idle limit is aborted as a retryable transport failure.
var llmHTTPTransport = newLLMHTTPTransport()

func newLLMHTTPTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     30 * time.Second,
			Interval: 10 * time.Second,
			Count:    3,
		},
	}
	transport.DialContext = dialer.DialContext
	return transport
}

// newLLMHTTPClient is the client for provider chat requests: the request
// timeout still bounds the whole exchange.
func newLLMHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: llmHTTPTransport}
}

const llmSSEIdleTimeoutDefault = 120 * time.Second

// errLLMStreamIdle is retryable: the attempt is abandoned, never its source.
var errLLMStreamIdle = errors.New("LLM SSE 空闲超时：长时间未收到任何事件")

// llmSSEIdleTimeout reads AICR_LLM_SSE_IDLE_TIMEOUT_SECONDS: unset means the
// 120 s default, 0 disables the watchdog. Thinking models stream reasoning
// deltas continuously, so two minutes of silence is a stalled connection.
func llmSSEIdleTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("AICR_LLM_SSE_IDLE_TIMEOUT_SECONDS"))
	if raw == "" {
		return llmSSEIdleTimeoutDefault
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < 0 {
		return llmSSEIdleTimeoutDefault
	}
	return time.Duration(seconds) * time.Second
}

// idleTimeoutBody closes the response body when no bytes arrive for the
// armed idle limit and reports errLLMStreamIdle to the reader. It is armed
// only once the reply is known to be SSE: a buffered JSON reply legitimately
// stays silent until the whole completion is generated.
type idleTimeoutBody struct {
	body io.ReadCloser

	mu      sync.Mutex
	idle    time.Duration
	timer   *time.Timer
	expired bool
	closed  bool
}

func newIdleTimeoutBody(body io.ReadCloser) *idleTimeoutBody {
	return &idleTimeoutBody{body: body}
}

func (b *idleTimeoutBody) arm(idle time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if idle <= 0 || b.closed || b.timer != nil {
		return
	}
	b.idle = idle
	b.timer = time.AfterFunc(idle, b.expire)
}

func (b *idleTimeoutBody) expire() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.expired = true
	b.mu.Unlock()
	_ = b.body.Close() // unblocks the pending Read
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.expired {
		return 0, errLLMStreamIdle
	}
	if n > 0 && b.timer != nil {
		b.timer.Reset(b.idle)
	}
	return n, err
}

func (b *idleTimeoutBody) Close() error {
	b.mu.Lock()
	b.closed = true
	if b.timer != nil {
		b.timer.Stop()
	}
	b.mu.Unlock()
	return b.body.Close()
}
