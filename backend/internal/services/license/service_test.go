package license

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/pkg/crypto"
)

func setupTestConfig(t *testing.T, strictMode bool, licenseFile string, pubKey string) {
	config.Config = &config.AppConfig{
		LicenseStrictMode: strictMode,
		LicenseFile:       licenseFile,
		LicensePublicKey:  pubKey,
	}
}

func TestService_DevelopmentMode(t *testing.T) {
	setupTestConfig(t, false, "", "")

	// 1. 在非严格模式且无配置时，应能正常创建服务
	svc, err := NewService()
	if err != nil {
		t.Fatalf("NewService failed in dev mode: %v", err)
	}
	if svc == nil {
		t.Fatal("Expected service to be created")
	}

	// 2. 验证开发模式默认权限
	if !svc.IsValid() {
		t.Error("Dev mode service should be valid")
	}
	if !svc.HasFeature("any-feature") {
		t.Error("Dev mode should allow all features")
	}
	if svc.GetTier() != "development" {
		t.Errorf("Expected dev tier, got %s", svc.GetTier())
	}
}

func TestService_StrictMode_Failure(t *testing.T) {
	// 严格模式且无公钥，应创建失败
	setupTestConfig(t, true, "dummy.lic", "")
	_, err := NewService()
	if err == nil {
		t.Error("Expected error in strict mode without public key")
	}
}

func TestService_StrictModeAllowsFirstActivation(t *testing.T) {
	_, pubKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	missingLicense := filepath.Join(t.TempDir(), "missing.lic")
	setupTestConfig(t, true, missingLicense, crypto.EncodePublicKey(pubKey))

	svc, err := NewService()
	if err != nil {
		t.Fatalf("strict mode should start when only the license is missing: %v", err)
	}
	if svc.IsValid() {
		t.Fatal("service without a license must remain invalid in strict mode")
	}
	if svc.HasFeature("any-feature") {
		t.Fatal("strict activation mode must not enable licensed features")
	}
	if svc.Info()["tier"] != "unlicensed" {
		t.Fatalf("expected unlicensed tier, got %v", svc.Info()["tier"])
	}
}

func TestService_WithValidLicense(t *testing.T) {
	// 1. 准备测试密钥对和数据
	privKey, pubKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	pubKeyStr := crypto.EncodePublicKey(pubKey)

	licData := &crypto.LicenseData{
		LicenseID: "lic-123",
		Tier:      "enterprise",
		ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
		Features:  []string{"code-scan", "ai-audit"},
		MaxUsers:  50,
	}

	err = crypto.SignLicense(licData, privKey)
	if err != nil {
		t.Fatalf("SignLicense failed: %v", err)
	}

	content, err := crypto.SerializeLicense(licData)
	if err != nil {
		t.Fatalf("SerializeLicense failed: %v", err)
	}

	// 2. 写入临时文件
	tmpDir := t.TempDir()
	licPath := filepath.Join(tmpDir, "test.lic")
	err = os.WriteFile(licPath, []byte(content), 0644)
	if err != nil {
		t.Fatalf("Failed to write mock license file: %v", err)
	}

	// 3. 配置并启动服务
	setupTestConfig(t, true, licPath, pubKeyStr)
	svc, err := NewService()
	if err != nil {
		t.Fatalf("NewService failed with valid license: %v", err)
	}

	// 4. 验证行为
	if !svc.IsValid() {
		t.Error("License should be valid")
	}
	if svc.GetTier() != "enterprise" {
		t.Errorf("Expected tier enterprise, got %s", svc.GetTier())
	}
	if svc.GetMaxUsers() != 50 {
		t.Errorf("Expected 50 users, got %d", svc.GetMaxUsers())
	}
	if !svc.HasFeature("code-scan") {
		t.Error("Expected code-scan feature to be enabled")
	}
	if svc.HasFeature("unknown-feature") {
		t.Error("Expected unknown-feature to be disabled")
	}

	info := svc.Info()
	if !info["licensed"].(bool) {
		t.Error("Info should report licensed=true")
	}
}

func TestService_ExpiredLicense(t *testing.T) {
	privKey, pubKey, _ := crypto.GenerateKeyPair()
	pubKeyStr := crypto.EncodePublicKey(pubKey)

	// 创建已过期的 License
	licData := &crypto.LicenseData{
		ExpiresAt: time.Now().Add(-24 * time.Hour).Unix(),
	}
	crypto.SignLicense(licData, privKey)
	content, _ := crypto.SerializeLicense(licData)

	tmpDir := t.TempDir()
	licPath := filepath.Join(tmpDir, "expired.lic")
	os.WriteFile(licPath, []byte(content), 0644)

	setupTestConfig(t, true, licPath, pubKeyStr)

	// An expired license must not prevent the activation endpoints from starting,
	// but the service must remain invalid and protected features stay disabled.
	svc, err := NewService()
	if err != nil {
		t.Fatalf("NewService should stay available for reactivation: %v", err)
	}
	if svc.IsValid() {
		t.Error("expired license must be invalid")
	}
	if svc.HasFeature("code-scan") {
		t.Error("expired license must not enable protected features")
	}
}
