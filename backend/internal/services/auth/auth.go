// Package auth 提供认证服务
// 功能：JWT 生成/验证、密码哈希、TOTP、双因素认证
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidToken   = errors.New("invalid token")
	ErrExpiredToken   = errors.New("token expired")
	ErrWrongTokenType = errors.New("wrong token type")
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

// ==================== 密码哈希 ====================

// HashPassword 哈希密码
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

// CheckPassword 验证密码
func CheckPassword(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// ==================== JWT ====================

// Claims JWT Claims
type Claims struct {
	TOTPBinding string `json:"totp_binding,omitempty"`
	UserID      string `json:"user_id"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	TokenType   string `json:"token_type"`
	jwt.RegisteredClaims
}

// GenerateToken 生成 JWT
func GenerateToken(userID, email, role string) (string, error) {
	return generateToken(userID, email, role, TokenTypeAccess, config.Config.JWTExpireHours)
}

// GenerateRefreshToken 生成只能用于换取新访问令牌的刷新令牌。
func GenerateRefreshToken(userID, email, role string) (string, error) {
	return generateToken(userID, email, role, TokenTypeRefresh, config.Config.RefreshExpireHours)
}

// GenerateTokenPair 同时生成访问令牌和刷新令牌。
func GenerateTokenPair(userID, email, role string) (string, string, error) {
	accessToken, err := GenerateToken(userID, email, role)
	if err != nil {
		return "", "", err
	}
	refreshToken, err := GenerateRefreshToken(userID, email, role)
	if err != nil {
		return "", "", err
	}
	return accessToken, refreshToken, nil
}

// TOTPBinding binds a verified session to the current enrollment without exposing its secret.
func TOTPBinding(secret string) string {
	if secret == "" {
		return ""
	}
	h := hmac.New(sha256.New, []byte(config.Config.JWTSecret))
	h.Write([]byte("aicr-totp-session:" + secret))
	return fmt.Sprintf("%x", h.Sum(nil))
}

// GenerateVerifiedTokenPair is called only after the account's second factor is verified.
func GenerateVerifiedTokenPair(userID, email, role, binding string) (string, string, error) {
	a, err := generateToken(userID, email, role, TokenTypeAccess, config.Config.JWTExpireHours, binding)
	if err != nil {
		return "", "", err
	}
	r, err := generateToken(userID, email, role, TokenTypeRefresh, config.Config.RefreshExpireHours, binding)
	return a, r, err
}

func generateToken(userID, email, role, tokenType string, expireHours int, binding ...string) (string, error) {
	if expireHours <= 0 {
		return "", fmt.Errorf("invalid token expiry")
	}
	now := time.Now()
	claims := &Claims{
		UserID:    userID,
		Email:     email,
		Role:      role,
		TokenType: tokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Duration(expireHours) * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    "aicr",
			Subject:   userID,
		},
	}

	if len(binding) > 0 {
		claims.TOTPBinding = binding[0]
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(config.Config.JWTSecret))
}

// ParseAccessToken 验证访问令牌类型。空类型仅用于兼容升级前已签发的访问令牌。
func ParseAccessToken(tokenString string) (*Claims, error) {
	claims, err := ParseToken(tokenString)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != "" && claims.TokenType != TokenTypeAccess {
		return nil, ErrWrongTokenType
	}
	return claims, nil
}

// ParseRefreshToken 只接受显式标记为 refresh 的令牌，访问令牌不能用于刷新。
func ParseRefreshToken(tokenString string) (*Claims, error) {
	claims, err := ParseToken(tokenString)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != TokenTypeRefresh {
		return nil, ErrWrongTokenType
	}
	return claims, nil
}

// ParseToken 解析 JWT
func ParseToken(tokenString string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(config.Config.JWTSecret), nil
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrExpiredToken
		}
		return nil, ErrInvalidToken
	}

	if !token.Valid {
		return nil, ErrInvalidToken
	}

	return claims, nil
}

// ==================== TOTP (RFC 6238) ====================
// 兼容 Google Authenticator / Microsoft Authenticator

// GenerateTOTPSecret 生成 TOTP 密钥
func GenerateTOTPSecret() (string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base32.StdEncoding.EncodeToString(secret), nil
}

// GenerateTOTPURI 生成 OTP Auth URI（用于二维码）
// 格式: otpauth://totp/Label?secret=SECRET&issuer=ISSUER
func GenerateTOTPURI(secret, account, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		issuer, account, secret, issuer)
}

// ValidateTOTP 验证 TOTP 码
// 允许前后各1个时间窗口的偏差（共90秒）
func ValidateTOTP(secret, code string) bool {
	key, err := base32.StdEncoding.DecodeString(strings.ToUpper(secret))
	if err != nil || len(key) == 0 {
		return false
	}
	if len(code) != 6 {
		return false
	}

	now := time.Now().Unix()
	// 检查当前窗口及前后各一个窗口
	for offset := -1; offset <= 1; offset++ {
		expected := generateTOTP(secret, now+int64(offset*30))
		if hmac.Equal([]byte(expected), []byte(code)) {
			return true
		}
	}
	return false
}

// generateTOTP 生成指定时间的 TOTP 码
func generateTOTP(secret string, timestamp int64) string {
	// 解码 secret
	key, err := base32.StdEncoding.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}

	// 计算时间窗口
	counter := timestamp / 30
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))

	// HMAC-SHA1
	h := hmac.New(sha1.New, key)
	h.Write(buf)
	hash := h.Sum(nil)

	// 动态截取
	offset := int(hash[len(hash)-1] & 0xf)
	code := binary.BigEndian.Uint32(hash[offset:offset+4]) & 0x7fffffff
	code = code % uint32(math.Pow10(6))

	return fmt.Sprintf("%06d", code)
}

// ==================== 邮件验证码（双因素） ====================

// GenerateEmailCode 生成6位邮件验证码
func GenerateEmailCode() string {
	code := make([]byte, 6)
	if _, err := rand.Read(code); err != nil {
		return "000000"
	}
	for i := range code {
		code[i] = byte('0') + (code[i] % 10)
	}
	return string(code)
}
