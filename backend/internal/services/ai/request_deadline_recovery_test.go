package ai

import (
	"context"
	"fmt"
	"testing"
)

func TestProviderWrappedDeadlineIsRecoverable(t *testing.T) {
	if !isProviderRequestTimeout(fmt.Errorf("SEC stream: %w", context.DeadlineExceeded)) {
		t.Fatal("request deadline must trigger batch splitting")
	}
	if isProviderRequestTimeout(context.Canceled) {
		t.Fatal("cancellation is not a recoverable request timeout")
	}
}
