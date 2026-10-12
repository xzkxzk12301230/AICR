package handlers

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/middleware"
	"github.com/aicr/platform/internal/services/auth"
	"github.com/gin-gonic/gin"
)

func testCurrentTOTP(secret string) string {
	key, _ := base32.StdEncoding.DecodeString(secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1000000)
}

func TestEnrolledLoginRequiresTOTPRegardlessOfGlobalSwitches(t *testing.T) {
	old := config.Config
	defer func() { config.Config = old }()
	secret := "JBSWY3DPEHPK3PXP"
	hash, _ := auth.HashPassword("correct-password")
	for _, enabled := range []bool{false, true} {
		config.Config = &config.AppConfig{AuthLocalEnabled: true, Auth2FAEnabled: enabled, AuthTOTPEnabled: enabled, JWTSecret: "test-only-key", JWTExpireHours: 1, RefreshExpireHours: 24}
		for _, code := range []string{"", "999999", testCurrentTOTP(secret)} {
			// Ensure the negative fixture cannot accidentally equal a currently accepted code.
			if code == "999999" && auth.ValidateTOTP(secret, code) {
				code = "invalid"
			}
			db, mock := securityDB(t)
			expectLoginReservation(mock, 1)
			expectLoginReservation(mock, 1)
			mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "email", "role", "is_active", "hashed_password", "totp_enabled", "totp_secret"}).AddRow("u", "u@test.local", "member", true, hash, true, secret))
			expectLoginReservation(mock, 1)
			valid := auth.ValidateTOTP(secret, code)
			if valid {
				mock.ExpectExec(`INSERT INTO "audit_logs"`).WillReturnResult(sqlmock.NewResult(1, 1))
			}
			r := gin.New()
			r.POST("/login", (&Handler{DB: db}).Login)
			body, _ := json.Marshal(map[string]string{"email": "u@test.local", "password": "correct-password", "totp_code": code})
			w := securityRequest(r, "POST", "/login", string(body))
			if !valid {
				if w.Code != 401 || strings.Contains(w.Body.String(), "access_token") {
					t.Fatal(w.Code, w.Body.String())
				}
				continue
			}
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			var response TokenResponse
			json.Unmarshal(w.Body.Bytes(), &response)
			claims, err := auth.ParseAccessToken(response.AccessToken)
			if err != nil || claims.TOTPBinding != auth.TOTPBinding(secret) {
				t.Fatal("missing verified TOTP binding", err)
			}
		}
	}
}

func TestEnrolledAccountRejectsPreFixAccessAndRefreshTokens(t *testing.T) {
	old := config.Config
	defer func() { config.Config = old }()
	config.Config = &config.AppConfig{JWTSecret: "test-only-key", JWTExpireHours: 1, RefreshExpireHours: 24}
	for _, binding := range []string{"", auth.TOTPBinding("old-enrollment")} {
		access, refresh, _ := auth.GenerateVerifiedTokenPair("u", "u@test.local", "member", binding)
		for _, refreshRequest := range []bool{false, true} {
			db, mock := securityDB(t)
			mock.ExpectQuery(`SELECT .*users`).WillReturnRows(sqlmock.NewRows([]string{"id", "is_active", "totp_enabled", "totp_secret"}).AddRow("u", true, true, "JBSWY3DPEHPK3PXP"))
			r := gin.New()
			if refreshRequest {
				r.POST("/refresh", (&Handler{DB: db}).RefreshToken)
				w := securityRequest(r, "POST", "/refresh", fmt.Sprintf(`{"refresh_token":%q}`, refresh))
				if w.Code != 401 {
					t.Fatal(w.Code, w.Body.String())
				}
			} else {
				r.Use(func(c *gin.Context) { c.Request.Header.Set("Authorization", "Bearer "+access) })
				r.GET("/me", middleware.JWTAuth(db), func(c *gin.Context) { c.Status(200) })
				w := securityRequest(r, "GET", "/me", "")
				if w.Code != 401 {
					t.Fatal(w.Code, w.Body.String())
				}
			}
		}
	}
}

func TestSensitiveMetadataRestrictedToSuperAdministrator(t *testing.T) {
	h := &Handler{}
	for _, role := range []string{"", "member", "auditor", "dept_admin"} {
		for _, handler := range []gin.HandlerFunc{h.GetMachineCode, h.GetLLMProviders, h.GetLLMProviderInfo} {
			r := gin.New()
			r.Use(func(c *gin.Context) { c.Set("user_role", role) })
			r.GET("/metadata", handler)
			w := securityRequest(r, "GET", "/metadata", "")
			if w.Code != 403 {
				t.Fatal(role, w.Code, w.Body.String())
			}
		}
	}
	data, _ := json.Marshal(SetupStatusResponse{SetupCompleted: true, Step: "done"})
	if strings.Contains(string(data), "admin") {
		t.Fatal("setup response leaks admin", string(data))
	}
}
