package auth

import (
	"errors"
	"testing"

	"github.com/aicr/platform/internal/config"
)

func TestGenerateTokenPairUsesDistinctTokenTypes(t *testing.T) {
	previousConfig := config.Config
	config.Config = &config.AppConfig{
		JWTSecret:          "test-secret-that-is-not-used-in-production",
		JWTExpireHours:     1,
		RefreshExpireHours: 24,
	}
	t.Cleanup(func() { config.Config = previousConfig })

	accessToken, refreshToken, err := GenerateTokenPair("user-1", "user@example.com", "admin")
	if err != nil {
		t.Fatalf("GenerateTokenPair() error = %v", err)
	}
	if accessToken == refreshToken {
		t.Fatal("access and refresh tokens must be distinct")
	}

	accessClaims, err := ParseAccessToken(accessToken)
	if err != nil {
		t.Fatalf("ParseAccessToken(accessToken) error = %v", err)
	}
	if accessClaims.TokenType != TokenTypeAccess {
		t.Fatalf("access token type = %q, want %q", accessClaims.TokenType, TokenTypeAccess)
	}

	refreshClaims, err := ParseRefreshToken(refreshToken)
	if err != nil {
		t.Fatalf("ParseRefreshToken(refreshToken) error = %v", err)
	}
	if refreshClaims.TokenType != TokenTypeRefresh {
		t.Fatalf("refresh token type = %q, want %q", refreshClaims.TokenType, TokenTypeRefresh)
	}

	if _, err := ParseRefreshToken(accessToken); !errors.Is(err, ErrWrongTokenType) {
		t.Fatalf("ParseRefreshToken(accessToken) error = %v, want %v", err, ErrWrongTokenType)
	}
	if _, err := ParseAccessToken(refreshToken); !errors.Is(err, ErrWrongTokenType) {
		t.Fatalf("ParseAccessToken(refreshToken) error = %v, want %v", err, ErrWrongTokenType)
	}
}
