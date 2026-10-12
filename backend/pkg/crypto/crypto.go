// Package crypto 提供 AICR 平台的加密工具
// 包含：Ed25519 签名验证、AES 加密、硬件指纹生成
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
)

const encryptedTextPrefix = "aicr:v1:"

type PublicKey = ed25519.PublicKey

// ==================== Ed25519 签名 ====================

// GenerateKeyPair 生成 Ed25519 密钥对
// 返回 (私钥, 公钥, 错误)
func GenerateKeyPair() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	return privateKey, publicKey, err
}

// Sign 用私钥签名数据
func Sign(privateKey ed25519.PrivateKey, data []byte) []byte {
	return ed25519.Sign(privateKey, data)
}

// Verify 验证签名
func Verify(publicKey ed25519.PublicKey, data, signature []byte) bool {
	return ed25519.Verify(publicKey, data, signature)
}

// EncodePrivateKey 编码私钥为字符串
func EncodePrivateKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key)
}

// DecodePrivateKey 解码私钥
func DecodePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	return ed25519.PrivateKey(b), nil
}

// EncodePublicKey 编码公钥为字符串
func EncodePublicKey(key ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(key)
}

// DecodePublicKey 解码公钥
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid public key size")
	}
	return ed25519.PublicKey(b), nil
}

// ==================== AES-GCM 加密 ====================

// AESEncrypt 使用 AES-GCM 加密
func AESEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// AESDecrypt 使用 AES-GCM 解密
func AESDecrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// AESEncryptString stores AES-GCM ciphertext in a UTF-8 safe text form.
func AESEncryptString(key []byte, plaintext string) (string, error) {
	ciphertext, err := AESEncrypt(key, []byte(plaintext))
	if err != nil {
		return "", err
	}
	return encryptedTextPrefix + base64.StdEncoding.EncodeToString(ciphertext), nil
}

// AESDecryptString decrypts text-safe ciphertext and accepts legacy raw ciphertext.
func AESDecryptString(key []byte, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("ciphertext is empty")
	}
	if strings.HasPrefix(value, encryptedTextPrefix) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, encryptedTextPrefix))
		if err != nil {
			return "", err
		}
		plain, err := AESDecrypt(key, raw)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	}
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil {
		if plain, decryptErr := AESDecrypt(key, raw); decryptErr == nil {
			return string(plain), nil
		}
	}
	plain, err := AESDecrypt(key, []byte(value))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// DeriveKey 从密码/种子派生 AES 密钥 (32字节 = AES-256)
func DeriveKey(seed string) []byte {
	h := sha256.Sum256([]byte(seed))
	return h[:]
}

// ==================== 硬件指纹 ====================

// HardwareFingerprint 生成硬件指纹
// 组合 MAC地址 + 主机名 + OS信息，生成唯一机器标识
// 设计为难以伪造且稳定的指纹
func HardwareFingerprint() string {
	var parts []string

	// 1. MAC 地址（取第一个物理网卡）
	mac := getPrimaryMAC()
	if mac != "" {
		parts = append(parts, "mac:"+mac)
	}

	// 2. 主机名
	hostname, err := os.Hostname()
	if err == nil {
		parts = append(parts, "host:"+hostname)
	}

	// 3. OS 和架构信息
	parts = append(parts, "os:"+runtime.GOOS)
	parts = append(parts, "arch:"+runtime.GOARCH)

	// 4. CPU 核心数（作为辅助标识）
	parts = append(parts, fmt.Sprintf("cpu:%d", runtime.NumCPU()))

	// 5. 平台特定标识
	if machineID := getMachineID(); machineID != "" {
		parts = append(parts, "mid:"+machineID)
	}

	// 组合后 HMAC-SHA256 生成最终指纹
	combined := strings.Join(parts, "|")
	h := hmac.New(sha256.New, []byte("aicr-hw-fingerprint-v1"))
	h.Write([]byte(combined))
	return hex.EncodeToString(h.Sum(nil))
}

// getPrimaryMAC 获取主网卡 MAC 地址
func getPrimaryMAC() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	for _, iface := range interfaces {
		// 跳过回环和未启用的接口
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		// 跳过虚拟网卡（常见前缀）
		name := strings.ToLower(iface.Name)
		if strings.Contains(name, "docker") || strings.Contains(name, "veth") ||
			strings.Contains(name, "br-") || strings.Contains(name, "virtual") {
			continue
		}
		mac := iface.HardwareAddr.String()
		if mac != "" && mac != "00:00:00:00:00:00" {
			return mac
		}
	}
	return ""
}

// getMachineID 获取机器唯一 ID
// Linux: /etc/machine-id 或 /var/lib/dbus/machine-id
// Windows: 注册表 MachineGuid
// macOS: IOPlatformUUID
func getMachineID() string {
	// 尝试 Linux 的 machine-id
	if data, err := os.ReadFile("/etc/machine-id"); err == nil {
		return strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile("/var/lib/dbus/machine-id"); err == nil {
		return strings.TrimSpace(string(data))
	}
	// Windows 和 macOS 需要通过系统命令获取，这里返回空
	// 实际部署时可通过 wmic 或 ioreg 获取
	return ""
}

// ==================== License 编码 ====================

// LicenseLicenseData License 数据结构
type LicenseData struct {
	// License 元信息
	LicenseID  string `json:"license_id"`  // 唯一 ID
	LicenseKey string `json:"license_key"` // 用户可见的 License Key
	Version    string `json:"version"`     // License 格式版本
	IssuedAt   int64  `json:"issued_at"`   // 签发时间 (unix timestamp)
	ExpiresAt  int64  `json:"expires_at"`  // 过期时间

	// 客户信息
	Customer string `json:"customer"` // 客户名称
	Email    string `json:"email"`    // 联系邮箱
	Company  string `json:"company"`  // 公司
	Tier     string `json:"tier"`     // community, professional, enterprise, ultimate

	// 授权范围
	MaxUsers    int      `json:"max_users"`    // 最大用户数
	MaxProjects int      `json:"max_projects"` // 最大项目数
	MaxScans    int      `json:"max_scans"`    // 月最大扫描次数，0=无限
	Features    []string `json:"features"`     // 启用的功能列表

	// 硬件绑定
	HardwareFingerprint string `json:"hw_fingerprint"` // 绑定的硬件指纹，空=不绑定

	// 签名
	Signature string `json:"signature"` // Ed25519 签名 (base64)
}

// EncodeLicense 编码 License 数据为字符串（用于签名）
func EncodeLicense(data *LicenseData) ([]byte, error) {
	// 创建副本，清除签名字段
	copyData := *data
	copyData.Signature = ""

	return json.Marshal(copyData)
}

// SignLicense 用私钥签名 License
func SignLicense(data *LicenseData, privateKey ed25519.PrivateKey) error {
	encoded, err := EncodeLicense(data)
	if err != nil {
		return err
	}
	sig := Sign(privateKey, encoded)
	data.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifyLicense 验证 License 签名
func VerifyLicense(data *LicenseData, publicKey ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(data.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}

	encoded, err := EncodeLicense(data)
	if err != nil {
		return err
	}

	if !Verify(publicKey, encoded, sig) {
		return errors.New("license signature verification failed")
	}

	return nil
}

// SerializeLicense 序列化 License 为文件内容
func SerializeLicense(data *LicenseData) (string, error) {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return "", err
	}
	// Base64 编码整个 License，增加逆向难度
	encoded := base64.StdEncoding.EncodeToString(b)
	return "AICR-LICENSE-V1:" + encoded, nil
}

// DeserializeLicense 从文件内容反序列化 License
func DeserializeLicense(content string) (*LicenseData, error) {
	content = strings.TrimSpace(content)
	prefix := "AICR-LICENSE-V1:"
	if !strings.HasPrefix(content, prefix) {
		return nil, errors.New("invalid license file format")
	}
	encoded := strings.TrimPrefix(content, prefix)
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid license encoding: %w", err)
	}

	var data LicenseData
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, fmt.Errorf("invalid license data: %w", err)
	}
	return &data, nil
}
