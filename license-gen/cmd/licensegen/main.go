// AICR License Generator - License 授权生成工具
// 用途：生成密钥对、签发 License 文件
// 安全：私钥必须安全保管，不可泄露；公钥嵌入后端用于验证
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aicr/license-gen/internal/generator"
	"github.com/aicr/platform/pkg/crypto"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "gen-keys":
		cmdGenKeys(os.Args[2:])
	case "gen-license":
		cmdGenLicense(os.Args[2:])
	case "verify":
		cmdVerify(os.Args[2:])
	case "hw-fingerprint":
		cmdHWFingerprint(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Printf("未知命令: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`
AICR License Generator - License 授权生成工具
================================================

命令:
  gen-keys        生成 Ed25519 密钥对（首次使用前必须执行）
  gen-license     生成 License 文件
  verify          验证 License 文件
  hw-fingerprint  生成当前机器的硬件指纹

用法:
  licensegen gen-keys -out <输出目录>
  licensegen gen-license -keys <密钥文件> -out <输出文件> [选项]
  licensegen verify -license <license文件> -pubkey <公钥字符串>
  licensegen hw-fingerprint

示例:
  # 1. 首次使用：生成密钥对
  licensegen gen-keys -out ./keys

  # 2. 获取客户机器的硬件指纹（客户需执行）
  licensegen hw-fingerprint

  # 3. 生成 License（绑定硬件）
  licensegen gen-license -keys ./keys/license_keys.json -out ./customer.lic \
    -customer "Acme Corp" -email "admin@acme.com" -tier enterprise \
    -max-users 50 -max-projects 100 -days 365 -hw-bind -hw-fp "客户提供的指纹"

  # 4. 验证 License
  licensegen verify -license ./customer.lic -pubkey "公钥字符串"
`)
}

// cmdGenKeys 生成密钥对
func cmdGenKeys(args []string) {
	fs := flag.NewFlagSet("gen-keys", flag.ExitOnError)
	outDir := fs.String("out", ".", "输出目录")
	fs.Parse(args)

	if err := generator.GenerateKeyPair(*outDir); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

// cmdGenLicense 生成 License
func cmdGenLicense(args []string) {
	fs := flag.NewFlagSet("gen-license", flag.ExitOnError)
	keysFile := fs.String("keys", "", "密钥对文件路径 (必填)")
	outFile := fs.String("out", "license.aicr", "输出 License 文件路径")
	customer := fs.String("customer", "", "客户名称 (必填)")
	email := fs.String("email", "", "联系邮箱 (必填)")
	company := fs.String("company", "", "公司名称")
	tier := fs.String("tier", "professional", "版本: community|professional|enterprise|ultimate")
	maxUsers := fs.Int("max-users", 10, "最大用户数")
	maxProjects := fs.Int("max-projects", 50, "最大项目数")
	maxScans := fs.Int("max-scans", 0, "月最大扫描次数 (0=无限)")
	days := fs.Int("days", 365, "有效天数")
	hwBind := fs.Bool("hw-bind", false, "是否绑定硬件指纹")
	hwFp := fs.String("hw-fp", "", "硬件指纹 (hw-bind=true 时必填)")
	features := fs.String("features", "", "功能列表 (逗号分隔，留空使用版本默认)")
	extendFile := fs.String("extend", "", "旧 License 文件路径 (用于续费时顺延时间)")

	fs.Parse(args)

	if *keysFile == "" || *customer == "" || *email == "" {
		fmt.Fprintln(os.Stderr, "错误: -keys, -customer, -email 为必填参数")
		fs.Usage()
		os.Exit(1)
	}

	if *hwBind && *hwFp == "" {
		fmt.Fprintln(os.Stderr, "错误: 启用硬件绑定 (-hw-bind) 时必须提供 -hw-fp")
		os.Exit(1)
	}

	var featureList []string
	if *features != "" {
		featureList = splitCSV(*features)
	}

	var extendFrom int64
	if *extendFile != "" {
		content, err := os.ReadFile(*extendFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取旧 License 失败: %v\n", err)
			os.Exit(1)
		}
		data, err := crypto.DeserializeLicense(string(content))
		if err != nil {
			fmt.Fprintf(os.Stderr, "解析旧 License 失败: %v\n", err)
			os.Exit(1)
		}
		extendFrom = data.ExpiresAt
	}

	opts := generator.LicenseOptions{
		Customer:      *customer,
		Email:         *email,
		Company:       *company,
		Tier:          *tier,
		MaxUsers:      *maxUsers,
		MaxProjects:   *maxProjects,
		MaxScans:      *maxScans,
		Features:      featureList,
		ValidDays:     *days,
		HWBind:        *hwBind,
		HWFingerprint: *hwFp,
		ExtendFrom:    extendFrom,
	}

	if err := generator.GenerateLicense(opts, *keysFile, *outFile); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

// cmdVerify 验证 License
func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	licenseFile := fs.String("license", "", "License 文件路径 (必填)")
	pubKey := fs.String("pubkey", "", "公钥字符串 (必填)")
	fs.Parse(args)

	if *licenseFile == "" || *pubKey == "" {
		fmt.Fprintln(os.Stderr, "错误: -license 和 -pubkey 为必填参数")
		os.Exit(1)
	}

	content, err := os.ReadFile(*licenseFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取文件失败: %v\n", err)
		os.Exit(1)
	}

	data, err := crypto.DeserializeLicense(string(content))
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析 License 失败: %v\n", err)
		os.Exit(1)
	}

	pk, err := crypto.DecodePublicKey(*pubKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析公钥失败: %v\n", err)
		os.Exit(1)
	}

	if err := crypto.VerifyLicense(data, pk); err != nil {
		fmt.Fprintf(os.Stderr, "验证失败: %v\n", err)
		os.Exit(1)
	}

	// 检查过期
	if data.ExpiresAt < time.Now().Unix() {
		fmt.Fprintf(os.Stderr, "License 已过期 (过期时间: %s)\n", time.Unix(data.ExpiresAt, 0).Format("2006-01-02"))
		os.Exit(1)
	}

	fmt.Println("=== License 验证通过 ===")
	fmt.Printf("License ID:  %s\n", data.LicenseID)
	fmt.Printf("License Key: %s\n", data.LicenseKey)
	fmt.Printf("客户:        %s (%s)\n", data.Customer, data.Email)
	fmt.Printf("版本:        %s\n", data.Tier)
	fmt.Printf("过期时间:    %s\n", time.Unix(data.ExpiresAt, 0).Format("2006-01-02"))
	fmt.Printf("最大用户:    %d\n", data.MaxUsers)
	fmt.Printf("最大项目:    %d\n", data.MaxProjects)
	fmt.Printf("功能:        %v\n", data.Features)
	if data.HardwareFingerprint != "" {
		fmt.Printf("硬件绑定:    是\n")
	}
}

// cmdHWFingerprint 生成硬件指纹
func cmdHWFingerprint(args []string) {
	fp := crypto.HardwareFingerprint()
	fmt.Println("=== 当前机器硬件指纹 ===")
	fmt.Println(fp)
	fmt.Println()
	fmt.Println("将此指纹提供给 AICR 授权方以生成绑定的 License")
}

func splitCSV(s string) []string {
	var result []string
	current := ""
	for _, c := range s {
		if c == ',' {
			if current != "" {
				result = append(result, current)
			}
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}
