package reponet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const SettingsKey = "repository_access.policy"

type Entry struct {
	Host  string   `json:"host"`
	CIDRs []string `json:"cidrs"`
}
type Settings struct {
	Entries []Entry `json:"entries"`
}

var policyDB atomic.Pointer[gorm.DB]

// Each outbound operation reads the shared DB: updates apply across replicas,
// including revocations. Database failures must not restore permissive defaults.
func ConfigureStore(db *gorm.DB) { policyDB.Store(db) }

func ValidateSettings(s *Settings) error {
	if len(s.Entries) > 256 {
		return fmt.Errorf("最多配置 256 个 Git 服务")
	}
	seen := map[string]bool{}
	for i := range s.Entries {
		e := &s.Entries[i]
		e.Host = strings.ToLower(strings.TrimSpace(e.Host))
		if e.Host == "" || strings.Contains(e.Host, ",") || seen[e.Host] {
			return fmt.Errorf("域名:端口不能为空或重复")
		}
		seen[e.Host] = true
		// Reuse the exact domain/port syntax validator without making DNS requests.
		_, err := resolvePolicy(context.Background(), "https://validation.example/r", "", e.Host, func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		})
		if err != nil {
			return fmt.Errorf("第 %d 条格式错误：填写精确域名:端口，不允许协议、路径、IP 或通配符", i+1)
		}
		if len(e.CIDRs) > 64 {
			return fmt.Errorf("每个服务最多配置 64 个 CIDR")
		}
		for j, raw := range e.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("第 %d 条 CIDR 格式错误", i+1)
			}
			e.CIDRs[j] = p.Masked().String()
		}
		if e.CIDRs == nil {
			e.CIDRs = []string{}
		}
	}
	if s.Entries == nil {
		s.Entries = []Entry{}
	}
	return nil
}

func (s Settings) policyValues() (string, string) {
	strict := map[string][]string{}
	hosts := []string{}
	for _, e := range s.Entries {
		if len(e.CIDRs) > 0 {
			strict[e.Host] = e.CIDRs
		} else {
			hosts = append(hosts, e.Host)
		}
	}
	raw, _ := json.Marshal(strict)
	return string(raw), strings.Join(hosts, ",")
}

func ReadSettings(ctx context.Context, db *gorm.DB) (Settings, error) {
	var s Settings
	if db == nil {
		return s, fmt.Errorf("repository policy database unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var row models.SystemSetting
	err := db.WithContext(ctx).Where("key = ?", SettingsKey).Take(&row).Error
	if err == nil {
		if err = json.Unmarshal([]byte(row.Value), &s); err != nil {
			return s, err
		}
		err = ValidateSettings(&s)
		return s, err
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return s, err
	}
	// Upgrade compatibility only, until the first UI save. An explicitly saved
	// empty list overrides old environment settings as well.
	entries := map[string][]string{}
	if raw := strings.TrimSpace(os.Getenv("AICR_GIT_PRIVATE_ALLOWLIST")); raw != "" {
		if err = json.Unmarshal([]byte(raw), &entries); err != nil {
			return s, err
		}
	}
	for _, cidrs := range entries {
		if len(cidrs) == 0 {
			return s, fmt.Errorf("legacy strict policy contains empty CIDRs; refusing to broaden access")
		}
	}
	if entries == nil {
		entries = map[string][]string{}
	}
	for _, host := range strings.Split(os.Getenv("AICR_GIT_TRUSTED_HOSTS"), ",") {
		host = strings.TrimSpace(host)
		if host != "" {
			if _, exists := entries[host]; !exists {
				entries[host] = nil
			}
		}
	}
	for host, cidrs := range entries {
		s.Entries = append(s.Entries, Entry{Host: host, CIDRs: cidrs})
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Host < s.Entries[j].Host })
	err = ValidateSettings(&s)
	return s, err
}
