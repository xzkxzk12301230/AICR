package sbom

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aicr/platform/internal/models"
	"gorm.io/gorm"
)

const PolicyKey = "sbom.license_policy"

func (p *Policy) Normalize() error {
	seen := map[string]bool{}
	for _, list := range [][]string{p.Allow, p.Deny} {
		if len(list) > 256 {
			return fmt.Errorf("每个清单最多支持 256 个 SPDX ID")
		}
		for i, entry := range list {
			id := CanonicalID(entry)
			if id == "" || seen[id] {
				return fmt.Errorf("无效或重复的 SPDX ID %q", entry)
			}
			list[i] = id
			seen[id] = true
		}
	}
	return nil
}

func LoadPolicy(db *gorm.DB) (Policy, error) {
	var row models.SystemSetting
	var p Policy
	err := db.Select("value").Take(&row, "key = ?", PolicyKey).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal([]byte(row.Value), &p); err != nil {
		return p, err
	}
	return p, p.Normalize()
}
