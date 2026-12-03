package ai

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
)

// Independent limits: raising rounds never silently raises calls or spend.
// Zero fields use existing defaults. A task snapshot freezes effective values.
type BusinessChainLimits struct {
	MaxRounds         int `json:"max_rounds"`
	MaxCalls          int `json:"max_calls"`
	MaxProviderCalls  int `json:"max_provider_calls"`
	MaxReservedTokens int `json:"max_reserved_tokens"`
}

const (
	BusinessChainAdaptiveMaxCalls         = 16
	BusinessChainAdaptiveMaxProviderCalls = 60
)

func DefaultBusinessChainLimits() BusinessChainLimits {
	return BusinessChainLimits{businessChainMaxRounds, businessChainMaxCalls, businessChainMaxProviderCalls, businessChainMaxReservedTokens}
}

func hasExplicitBusinessChainLimitField(config, field, env string) bool {
	if os.Getenv(env) != "" {
		return true
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(config), &object) == nil && object["business_chain_limits"] != nil {
		var overrides map[string]json.RawMessage
		if json.Unmarshal(object["business_chain_limits"], &overrides) == nil {
			raw, ok := overrides[field]
			if ok && string(raw) != "null" {
				var n int
				return json.Unmarshal(raw, &n) == nil && n > 0
			}
		}
	}
	return false
}

// AdaptiveBusinessChainLimits raises unconfigured per-chain logical and physical
// call budgets (14 -> 16 logical calls, 42 -> 60 physical provider calls, and
// 2M reserved tokens for >32K context models) on live task runs without mutating
// DefaultBusinessChainLimits or overriding explicit env/task configuration.
func AdaptiveBusinessChainLimits(base BusinessChainLimits, config string, contextWindow int) BusinessChainLimits {
	out, _ := NormalizeBusinessChainLimits(base)
	if !hasExplicitBusinessChainLimitField(config, "max_calls", "AICR_BUSINESS_CHAIN_MAX_CALLS") && out.MaxCalls < BusinessChainAdaptiveMaxCalls {
		out.MaxCalls = BusinessChainAdaptiveMaxCalls
	}
	if !hasExplicitBusinessChainLimitField(config, "max_provider_calls", "AICR_BUSINESS_CHAIN_MAX_PROVIDER_CALLS") && out.MaxProviderCalls < BusinessChainAdaptiveMaxProviderCalls {
		out.MaxProviderCalls = BusinessChainAdaptiveMaxProviderCalls
	}
	if !hasExplicitBusinessChainLimitField(config, "max_reserved_tokens", "AICR_BUSINESS_CHAIN_MAX_RESERVED_TOKENS") && contextWindow > 32768 && out.MaxReservedTokens < 2048000 {
		out.MaxReservedTokens = 2048000
	}
	effective, _ := NormalizeBusinessChainLimits(out)
	return effective
}

func NormalizeBusinessChainLimits(in BusinessChainLimits) (BusinessChainLimits, []string) {
	out := DefaultBusinessChainLimits()
	var notes []string
	for _, field := range []struct {
		name           string
		value, ceiling int
		target         *int
	}{
		{"max_rounds", in.MaxRounds, 24, &out.MaxRounds},
		{"max_calls", in.MaxCalls, 28, &out.MaxCalls},
		{"max_provider_calls", in.MaxProviderCalls, 84, &out.MaxProviderCalls},
		{"max_reserved_tokens", in.MaxReservedTokens, 2048000, &out.MaxReservedTokens},
	} {
		if field.value == 0 {
			continue
		}
		if field.value < 1 || field.value > field.ceiling {
			notes = append(notes, fmt.Sprintf("%s must be 1..%d; default retained", field.name, field.ceiling))
			continue
		}
		*field.target = field.value
	}
	return out, notes
}

// Called at task setup, not per model request. Task JSON overrides deployment
// defaults; invalid fields never disable a bound or poison other valid fields.
func ConfiguredBusinessChainLimits(config string) (BusinessChainLimits, []string) {
	values := map[string]int{}
	var notes []string
	for _, key := range []struct{ field, env string }{
		{"max_rounds", "AICR_BUSINESS_CHAIN_MAX_ROUNDS"},
		{"max_calls", "AICR_BUSINESS_CHAIN_MAX_CALLS"},
		{"max_provider_calls", "AICR_BUSINESS_CHAIN_MAX_PROVIDER_CALLS"},
		{"max_reserved_tokens", "AICR_BUSINESS_CHAIN_MAX_RESERVED_TOKENS"},
	} {
		if raw := os.Getenv(key.env); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				notes = append(notes, key.env+": invalid integer; default retained")
			} else {
				values[key.field] = n
			}
		}
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(config), &object) == nil && object["business_chain_limits"] != nil {
		var overrides map[string]json.RawMessage
		if json.Unmarshal(object["business_chain_limits"], &overrides) != nil {
			notes = append(notes, "business_chain_limits: expected object")
		} else {
			for key, raw := range overrides {
				switch key {
				case "max_rounds", "max_calls", "max_provider_calls", "max_reserved_tokens":
					var n int
					if string(raw) == "null" || json.Unmarshal(raw, &n) != nil {
						notes = append(notes, key+": invalid task integer; default retained")
						values[key] = 0
					} else {
						values[key] = n
					}
				default:
					notes = append(notes, "unknown business_chain_limits field ignored")
				}
			}
		}
	}
	raw, _ := json.Marshal(values)
	var requested BusinessChainLimits
	_ = json.Unmarshal(raw, &requested)
	effective, validation := NormalizeBusinessChainLimits(requested)
	notes = append(notes, validation...)
	sort.Strings(notes)
	return effective, notes
}
