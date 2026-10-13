package ai

import (
	"os"
	"sort"
	"strings"
	"sync"
)

// Stable-instruction hoisting for provider prompt caches. Stage prompts embed
// long, unchanging instruction blocks (output contracts, verification rules)
// after the per-candidate data, so two requests of the same stage share only
// a short prefix and prefix caches (OpenAI-compatible automatic caching,
// DeepSeek context caching, vLLM automatic prefix caching, Anthropic
// cache_control) rarely hit. When AICR_LLM_HOIST_STABLE_INSTRUCTIONS=true the
// transport moves registered blocks verbatim into the system message, in a
// fixed order, ahead of anything request-specific. Instructions are unchanged;
// only their position and role move (system outranks data, which also helps
// against injected text). Compare recall with evalgate before enabling.
const StableInstructionHoistEnv = "AICR_LLM_HOIST_STABLE_INSTRUCTIONS"

// requestNotesMarker separates request-specific notes from the cacheable
// system prefix.
const requestNotesMarker = "\n\n[AICR request notes]\n"

var stableInstructions struct {
	once     sync.Once
	ordered  []string // canonical order in the system message
	byLength []string // removal order: containing blocks first
}

func stableInstructionBlocks() ([]string, []string) {
	stableInstructions.once.Do(func() {
		seen := map[string]bool{}
		add := func(block string) {
			block = strings.TrimSpace(block)
			if len(block) < 200 || seen[block] {
				return
			}
			seen[block] = true
			stableInstructions.ordered = append(stableInstructions.ordered, block)
		}
		for _, language := range []string{"zh-CN", "en-US"} {
			input := AgentInput{Context: map[string]string{"output_language": language}}
			for _, key := range []string{"prompt.scanner", "prompt.analyzer", "prompt.confirmer"} {
				add(appendAgentOutputContract("", key, input))
			}
		}
		for _, block := range []string{
			blindConfirmationInstruction, verificationDecisionFieldContract, disclosureVerificationInstruction,
			strictTaintVerificationInstruction(), businessLogicVerificationInstruction(), intrinsicVerificationInstruction(),
			scannerSourceRoleInstruction,
		} {
			add(block)
		}
		stableInstructions.byLength = append([]string(nil), stableInstructions.ordered...)
		sort.SliceStable(stableInstructions.byLength, func(i, j int) bool {
			return len(stableInstructions.byLength[i]) > len(stableInstructions.byLength[j])
		})
	})
	return stableInstructions.ordered, stableInstructions.byLength
}

func stableInstructionHoistingEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(StableInstructionHoistEnv)), "true")
}

// hoistStableInstructions moves registered blocks out of data messages into
// the system message. Each block is moved at most once per message.
func hoistStableInstructions(messages []Message) []Message {
	if len(messages) == 0 {
		return messages
	}
	ordered, byLength := stableInstructionBlocks()
	used := map[string]bool{}
	result := make([]Message, len(messages))
	copy(result, messages)
	for i := range result {
		if result[i].Role == "system" {
			continue
		}
		for _, block := range byLength {
			if strings.Contains(result[i].Content, block) {
				result[i].Content = strings.Replace(result[i].Content, block, "", 1)
				used[block] = true
			}
		}
	}
	if len(used) == 0 {
		return messages
	}
	var hoisted []string
	for _, block := range ordered {
		if used[block] {
			hoisted = append(hoisted, block)
		}
	}
	text := strings.Join(hoisted, "\n\n")
	if result[0].Role == "system" {
		result[0].Content = strings.TrimSpace(result[0].Content) + "\n\n" + text
		return result
	}
	return append([]Message{{Role: "system", Content: text}}, result...)
}

// splitCacheableSystem separates the cacheable system prefix from
// request-specific notes appended after requestNotesMarker.
func splitCacheableSystem(system string) (string, string) {
	if index := strings.Index(system, requestNotesMarker); index >= 0 {
		return system[:index], strings.TrimSpace(system[index+len(requestNotesMarker):])
	}
	return system, ""
}
