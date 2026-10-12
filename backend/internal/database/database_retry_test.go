package database

import (
	"errors"
	"testing"
)

func TestRetryDatabaseInitEventuallySucceeds(t *testing.T) {
	attempts := 0
	err := retryDatabaseInit(4, 0, func() error {
		attempts++
		if attempts < 3 {
			return errors.New("not ready")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("retry result err=%v attempts=%d, want success on attempt 3", err, attempts)
	}
}

func TestRetryDatabaseInitReturnsLastError(t *testing.T) {
	want := errors.New("still unavailable")
	attempts := 0
	err := retryDatabaseInit(2, 0, func() error {
		attempts++
		return want
	})
	if !errors.Is(err, want) || attempts != 2 {
		t.Fatalf("retry result err=%v attempts=%d, want final error after 2 attempts", err, attempts)
	}
}
