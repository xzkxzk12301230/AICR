// Package license 提供 License 验证服务
// 功能：加载 License、验证签名、检查过期、硬件绑定、功能权限
package license

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/pkg/crypto"
)

var (
	ErrNoLicense        = errors.New("no license found")
	ErrInvalidSignature = errors.New("invalid license signature")
	ErrExpired          = errors.New("license expired")
	ErrHWMismatch       = errors.New("hardware fingerprint mismatch")
	ErrFeatureDisabled  = errors.New("feature not licensed")
)

// Service License 验证服务
type Service struct {
	data      *crypto.LicenseData
	pubKey    crypto.PublicKey
	mu        sync.RWMutex
	lastCheck time.Time
	stopChan  chan struct{}
}

// PublicKey 类型别名
type PublicKey = crypto.PublicKey

// NewService 创建 License 服务
func NewService() (*Service, error) {
	s := &Service{}

	// 解析公钥
	if config.Config.LicensePublicKey == "" {
		if config.Config.LicenseStrictMode {
			return nil, errors.New("LICENSE_PUBLIC_KEY not configured")
		}
		// 非严格模式，允许无 license 运行（开发模式）
		return s, nil
	}

	pubKey, err := crypto.DecodePublicKey(config.Config.LicensePublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid license public key: %w", err)
	}
	s.pubKey = pubKey

	// 加载 License 文件
	if err := s.Load(); err != nil {
		// Keep the service running when the public key is configured but the
		// license is absent, expired, or invalid. Strict mode still reports the
		// service as unlicensed and middleware blocks protected APIs, while the
		// public machine-code and activation endpoints remain available. This is
		// required for first-time activation on a newly deployed machine.
		return s, nil
	}

	return s, nil
}

// Load 从文件加载 License
func (s *Service) Load() error {
	content, err := os.ReadFile(config.Config.LicenseFile)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoLicense, err)
	}

	data, err := crypto.DeserializeLicense(string(content))
	if err != nil {
		return fmt.Errorf("invalid license file: %w", err)
	}

	// 验证签名
	if err := crypto.VerifyLicense(data, s.pubKey); err != nil {
		return ErrInvalidSignature
	}

	// 验证硬件指纹
	if data.HardwareFingerprint != "" {
		currentFP := crypto.HardwareFingerprint()
		if currentFP != data.HardwareFingerprint {
			return ErrHWMismatch
		}
	}
	if time.Now().Unix() > data.ExpiresAt {
		return ErrExpired
	}

	s.mu.Lock()
	s.data = data
	s.lastCheck = time.Now()
	s.mu.Unlock()

	return nil
}

// Validate 执行完整验证（启动时和定期检查时调用）
func (s *Service) Validate() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.data == nil {
		if config.Config.LicenseStrictMode {
			return ErrNoLicense
		}
		return nil // 开发模式
	}

	// 检查过期
	if time.Now().Unix() > s.data.ExpiresAt {
		return ErrExpired
	}

	// 检查硬件指纹
	if s.data.HardwareFingerprint != "" {
		currentFP := crypto.HardwareFingerprint()
		if currentFP != s.data.HardwareFingerprint {
			return ErrHWMismatch
		}
	}

	return nil
}

// IsValid License 是否有效
func (s *Service) IsValid() bool {
	return s.Validate() == nil
}

// GetData 获取 License 数据
func (s *Service) GetData() *crypto.LicenseData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data
}

// HasFeature 检查是否拥有某功能权限
func (s *Service) HasFeature(feature string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.data == nil {
		// 开发模式（无 license），允许所有功能
		if !config.Config.LicenseStrictMode {
			return true
		}
		return false
	}

	for _, f := range s.data.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// GetTier 获取 License 版本
func (s *Service) GetTier() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data == nil {
		return "development"
	}
	return s.data.Tier
}

// GetMaxUsers 获取最大用户数
func (s *Service) GetMaxUsers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data == nil {
		return 0 // 无限制
	}
	return s.data.MaxUsers
}

// GetMaxProjects 获取最大项目数
func (s *Service) GetMaxProjects() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data == nil {
		return 0
	}
	return s.data.MaxProjects
}

// StartPeriodicCheck 启动定期检查（每小时检查一次 License 有效性）
func (s *Service) StartPeriodicCheck() {
	s.mu.Lock()
	if s.stopChan != nil {
		s.mu.Unlock()
		return
	}
	s.stopChan = make(chan struct{})
	s.mu.Unlock()

	ticker := time.NewTicker(time.Hour)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := s.Validate(); err != nil {
					// License 失效，记录日志
					fmt.Printf("[AICR] License validation failed: %v\n", err)
					// 在严格模式下，可以选择关闭服务
				}
			case <-s.stopChan:
				return
			}
		}
	}()
}

// StopPeriodicCheck 停止定期检查
func (s *Service) StopPeriodicCheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopChan != nil {
		close(s.stopChan)
		s.stopChan = nil
	}
}

// Info 返回 License 摘要信息（用于前端展示）
func (s *Service) Info() map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.data == nil {
		if config.Config.LicenseStrictMode {
			return map[string]interface{}{
				"licensed": false,
				"tier":     "unlicensed",
				"message":  "License activation required",
			}
		}
		return map[string]interface{}{
			"licensed": false,
			"tier":     "development",
			"message":  "Development mode - no license required",
		}
	}

	return map[string]interface{}{
		"licensed":     true,
		"license_id":   s.data.LicenseID,
		"customer":     s.data.Customer,
		"email":        s.data.Email,
		"tier":         s.data.Tier,
		"expires_at":   s.data.ExpiresAt,
		"max_users":    s.data.MaxUsers,
		"max_projects": s.data.MaxProjects,
		"features":     s.data.Features,
		"hw_bound":     s.data.HardwareFingerprint != "",
	}
}
