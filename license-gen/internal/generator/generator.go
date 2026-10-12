// Package generator 提供 License 生成功能
package generator

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aicr/platform/pkg/crypto"
)

// KeyPair 密钥对文件结构
type KeyPair struct {
	PrivateKey string `json:"private_key"` // base64
	PublicKey  string `json:"public_key"`  // base64
	Generated  int64  `json:"generated"`
}

// GenerateKeyPair 生成密钥对并保存到文件
// 私钥必须安全保管，公钥嵌入到 AICR 后端用于验证
func GenerateKeyPair(outputDir string) error {
	privKey, pubKey, err := crypto.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generate key pair: %w", err)
	}

	kp := KeyPair{
		PrivateKey: crypto.EncodePrivateKey(privKey),
		PublicKey:  crypto.EncodePublicKey(pubKey),
		Generated:  time.Now().Unix(),
	}

	// 保存密钥对到文件
	data, _ := json.MarshalIndent(kp, "", "  ")
	keyFile := filepath.Join(outputDir, "license_keys.json")
	if err := os.WriteFile(keyFile, data, 0600); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}

	// 单独保存公钥（用于嵌入后端）
	pubFile := filepath.Join(outputDir, "license_public_key.txt")
	if err := os.WriteFile(pubFile, []byte(kp.PublicKey), 0644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}

	fmt.Println("=== 密钥对生成成功 ===")
	fmt.Printf("密钥对文件: %s (请安全保管，不要泄露)\n", keyFile)
	fmt.Printf("公钥文件:   %s (嵌入到后端用于验证)\n", pubFile)
	fmt.Println()
	fmt.Println("公钥内容 (将此内容设置为后端环境变量 LICENSE_PUBLIC_KEY):")
	fmt.Println(kp.PublicKey)
	fmt.Println()

	return nil
}

// LicenseOptions License 生成选项
type LicenseOptions struct {
	Customer      string
	Email         string
	Company       string
	Tier          string // community, professional, enterprise, ultimate
	MaxUsers      int
	MaxProjects   int
	MaxScans      int
	Features      []string
	ValidDays     int    // 有效天数
	HWBind        bool   // 是否绑定硬件指纹
	HWFingerprint string // 硬件指纹（如果 HWBind=true）
	ExtendFrom    int64  // 旧 License 的过期时间（Unix秒），用于续费
}

// GenerateLicense 生成 License 文件
func GenerateLicense(opts LicenseOptions, keyPairFile, outputFile string) error {
	// 读取密钥对
	data, err := os.ReadFile(keyPairFile)
	if err != nil {
		return fmt.Errorf("read key pair file: %w", err)
	}

	var kp KeyPair
	if err := json.Unmarshal(data, &kp); err != nil {
		return fmt.Errorf("parse key pair: %w", err)
	}

	privKey, err := crypto.DecodePrivateKey(kp.PrivateKey)
	if err != nil {
		return fmt.Errorf("decode private key: %w", err)
	}

	// 设置默认功能
	if len(opts.Features) == 0 {
		opts.Features = getDefaultFeatures(opts.Tier)
	}

	// 构建 License 数据
	now := time.Now()

	expiresAt := now.AddDate(0, 0, opts.ValidDays).Unix()
	// 如果提供了 ExtendFrom 且尚未过期，则从 ExtendFrom 开始顺延
	if opts.ExtendFrom > now.Unix() {
		expiresAt = time.Unix(opts.ExtendFrom, 0).AddDate(0, 0, opts.ValidDays).Unix()
	}

	licenseData := &crypto.LicenseData{
		LicenseID:   generateLicenseID(),
		LicenseKey:  generateLicenseKey(opts.Customer),
		Version:     "1.0",
		IssuedAt:    now.Unix(),
		ExpiresAt:   expiresAt,
		Customer:    opts.Customer,
		Email:       opts.Email,
		Company:     opts.Company,
		Tier:        opts.Tier,
		MaxUsers:    opts.MaxUsers,
		MaxProjects: opts.MaxProjects,
		MaxScans:    opts.MaxScans,
		Features:    opts.Features,
		HardwareFingerprint: func() string {
			if opts.HWBind {
				return opts.HWFingerprint
			}
			return ""
		}(),
	}

	// 签名
	if err := crypto.SignLicense(licenseData, privKey); err != nil {
		return fmt.Errorf("sign license: %w", err)
	}

	// 序列化
	content, err := crypto.SerializeLicense(licenseData)
	if err != nil {
		return fmt.Errorf("serialize license: %w", err)
	}

	// 写入文件
	if err := os.WriteFile(outputFile, []byte(content), 0644); err != nil {
		return fmt.Errorf("write license file: %w", err)
	}

	fmt.Println("=== License 生成成功 ===")
	fmt.Printf("License 文件: %s\n", outputFile)
	fmt.Printf("License ID:   %s\n", licenseData.LicenseID)
	fmt.Printf("License Key:  %s\n", licenseData.LicenseKey)
	fmt.Printf("客户:         %s (%s)\n", opts.Customer, opts.Email)
	fmt.Printf("版本:         %s\n", opts.Tier)
	fmt.Printf("有效期:       %d 天 (至 %s)\n", opts.ValidDays, time.Unix(licenseData.ExpiresAt, 0).Format("2006-01-02"))
	fmt.Printf("最大用户数:   %d\n", opts.MaxUsers)
	fmt.Printf("最大项目数:   %d\n", opts.MaxProjects)
	fmt.Printf("月扫描上限:   %d (0=无限)\n", opts.MaxScans)
	fmt.Printf("硬件绑定:     %v\n", opts.HWBind)
	fmt.Printf("功能列表:     %v\n", opts.Features)

	return nil
}

// getDefaultFeatures 根据版本获取默认功能列表
func getDefaultFeatures(tier string) []string {
	switch tier {
	case "community":
		return []string{"local_scan", "basic_rules", "single_user"}
	case "professional":
		return []string{"local_scan", "basic_rules", "advanced_rules", "agent_scan", "rag", "cicd_api", "report_export"}
	case "enterprise":
		return []string{"local_scan", "basic_rules", "advanced_rules", "agent_scan", "rag", "cicd_api",
			"report_export", "multi_dept", "ldap_auth", "oauth2", "totp_2fa", "email_2fa", "custom_rules", "api_access"}
	case "ultimate":
		return []string{"local_scan", "basic_rules", "advanced_rules", "agent_scan", "rag", "cicd_api",
			"report_export", "multi_dept", "ldap_auth", "oauth2", "totp_2fa", "email_2fa", "custom_rules",
			"api_access", "white_label", "custom_llm", "sla_support", "priority_scan"}
	default:
		return []string{"local_scan"}
	}
}

// generateLicenseID 生成 License ID
func generateLicenseID() string {
	return fmt.Sprintf("AICR-LIC-%d", time.Now().UnixNano())
}

// generateLicenseKey 生成用户可见的 License Key
func generateLicenseKey(customer string) string {
	return fmt.Sprintf("AICR-%s-%d", customer[:min(4, len(customer))], time.Now().Unix())
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
