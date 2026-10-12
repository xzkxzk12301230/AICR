package ai

import "context"

type verificationJSONContextKey struct{}

func withVerificationJSON(ctx context.Context) context.Context {
	return context.WithValue(ctx, verificationJSONContextKey{}, true)
}

func verificationJSONRequested(ctx context.Context) bool {
	enabled, _ := ctx.Value(verificationJSONContextKey{}).(bool)
	return enabled
}
