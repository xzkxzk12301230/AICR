package crypto

import (
	"strings"
	"testing"
	"time"
)

// TestEd25519 测试 Ed25519 签名与验签，以及密钥的编码与解码
func TestEd25519(t *testing.T) {
	// 1. 生成密钥对
	privateKey, publicKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if privateKey == nil || publicKey == nil {
		t.Fatal("Keys should not be nil")
	}

	// 2. 签名与验签
	data := []byte("hello aicr")
	signature := Sign(privateKey, data)
	if !Verify(publicKey, data, signature) {
		t.Error("Signature verification failed")
	}

	// 验签失败测试
	wrongData := []byte("hello aicr modified")
	if Verify(publicKey, wrongData, signature) {
		t.Error("Signature verification should fail for wrong data")
	}

	// 3. 密钥编码解码
	encodedPriv := EncodePrivateKey(privateKey)
	decodedPriv, err := DecodePrivateKey(encodedPriv)
	if err != nil {
		t.Errorf("DecodePrivateKey failed: %v", err)
	}
	if string(privateKey) != string(decodedPriv) {
		t.Error("Decoded private key does not match original")
	}

	encodedPub := EncodePublicKey(publicKey)
	decodedPub, err := DecodePublicKey(encodedPub)
	if err != nil {
		t.Errorf("DecodePublicKey failed: %v", err)
	}
	if string(publicKey) != string(decodedPub) {
		t.Error("Decoded public key does not match original")
	}
}

// TestAESGCM 测试 AES-GCM 加密与解密
func TestAESGCM(t *testing.T) {
	key := DeriveKey("aicr-test-seed") // 获取 32 字节密钥
	plaintext := []byte("sensitive data")

	// 1. 字节加密解密
	ciphertext, err := AESEncrypt(key, plaintext)
	if err != nil {
		t.Fatalf("AESEncrypt failed: %v", err)
	}

	decrypted, err := AESDecrypt(key, ciphertext)
	if err != nil {
		t.Fatalf("AESDecrypt failed: %v", err)
	}
	if string(plaintext) != string(decrypted) {
		t.Errorf("Expected %s, got %s", plaintext, decrypted)
	}

	// 2. 字符串加密解密
	plainString := "super secret string"
	cipherString, err := AESEncryptString(key, plainString)
	if err != nil {
		t.Fatalf("AESEncryptString failed: %v", err)
	}
	if !strings.HasPrefix(cipherString, encryptedTextPrefix) {
		t.Errorf("CipherString missing prefix, got: %s", cipherString)
	}

	decryptedString, err := AESDecryptString(key, cipherString)
	if err != nil {
		t.Fatalf("AESDecryptString failed: %v", err)
	}
	if decryptedString != plainString {
		t.Errorf("Expected %s, got %s", plainString, decryptedString)
	}
}

// TestHardwareFingerprint 测试硬件指纹生成
func TestHardwareFingerprint(t *testing.T) {
	fp1 := HardwareFingerprint()
	if fp1 == "" {
		t.Error("HardwareFingerprint returned empty string")
	}

	fp2 := HardwareFingerprint()
	if fp1 != fp2 {
		t.Errorf("HardwareFingerprint is not stable: %s != %s", fp1, fp2)
	}
}

// TestLicense 综合测试 License 签名、验证、序列化
func TestLicense(t *testing.T) {
	privateKey, publicKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}

	// 1. 创建 License 数据
	data := &LicenseData{
		LicenseID:           "test-lic-001",
		LicenseKey:          "XXXX-YYYY-ZZZZ",
		Version:             "v1",
		IssuedAt:            time.Now().Unix(),
		ExpiresAt:           time.Now().Add(24 * time.Hour).Unix(),
		Customer:            "AICR Test Customer",
		Tier:                "enterprise",
		MaxUsers:            100,
		MaxProjects:         50,
		HardwareFingerprint: HardwareFingerprint(),
	}

	// 2. 签名 License
	err = SignLicense(data, privateKey)
	if err != nil {
		t.Fatalf("SignLicense failed: %v", err)
	}
	if data.Signature == "" {
		t.Error("Signature is empty after SignLicense")
	}

	// 3. 验证 License
	err = VerifyLicense(data, publicKey)
	if err != nil {
		t.Fatalf("VerifyLicense failed: %v", err)
	}

	// 4. 篡改 License 数据以测试验证失败
	data.MaxUsers = 999
	err = VerifyLicense(data, publicKey)
	if err == nil {
		t.Error("VerifyLicense should fail after data tampering")
	}

	// 恢复数据
	data.MaxUsers = 100

	// 5. 序列化与反序列化
	serialized, err := SerializeLicense(data)
	if err != nil {
		t.Fatalf("SerializeLicense failed: %v", err)
	}

	deserialized, err := DeserializeLicense(serialized)
	if err != nil {
		t.Fatalf("DeserializeLicense failed: %v", err)
	}

	if deserialized.LicenseID != data.LicenseID || deserialized.Customer != data.Customer {
		t.Error("Deserialized data does not match original")
	}

	// 重新验证反序列化后的数据
	err = VerifyLicense(deserialized, publicKey)
	if err != nil {
		t.Fatalf("VerifyLicense on deserialized data failed: %v", err)
	}
}
