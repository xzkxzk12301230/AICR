package ai

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"sort"
	"strings"
	"sync"
)

// Long, stable instructions live in prompts/*.md so they can be reviewed and
// diffed as text. PromptSetVersion fingerprints everything the built-in
// stages send that does not depend on the scanned code: these files, the
// stage output contracts and the untrusted-source policy. Scans record it in
// their snapshot and on every finding, so a result can be traced to the exact
// prompt set that produced it, and evalgate comparisons across prompt changes
// are explicit.
//
//go:embed prompts/*.md
var promptFiles embed.FS

func promptText(name string) string {
	raw, err := promptFiles.ReadFile("prompts/" + name)
	if err != nil {
		panic("missing embedded prompt " + name + ": " + err.Error())
	}
	return strings.TrimSuffix(string(raw), "\n")
}

var promptSet struct {
	once    sync.Once
	version string
}

// PromptSetVersion is "prompts-" plus 12 hex characters.
func PromptSetVersion() string {
	promptSet.once.Do(func() {
		hash := sha256.New()
		names, _ := fs.Glob(promptFiles, "prompts/*.md")
		sort.Strings(names)
		for _, name := range names {
			raw, _ := promptFiles.ReadFile(name)
			hash.Write([]byte(name + "\x00"))
			hash.Write(raw)
			hash.Write([]byte{0})
		}
		for _, language := range []string{"zh-CN", "en-US"} {
			input := AgentInput{Context: map[string]string{"output_language": language}}
			for _, key := range []string{"prompt.scanner", "prompt.analyzer", "prompt.confirmer"} {
				hash.Write([]byte(appendAgentOutputContract("", key, input)))
				hash.Write([]byte{0})
			}
		}
		hash.Write([]byte(untrustedSourcePolicy))
		hash.Write([]byte("\x00" + businessChainInstruction + "\x00" + businessChainEntryContractInstruction))
		hash.Write([]byte("\x00" + evidenceIDInstruction + "\x00" + structuredLookupInstruction + "\x00" + dependencyNavigationInstruction))
		promptSet.version = "prompts-" + hex.EncodeToString(hash.Sum(nil))[:12]
	})
	return promptSet.version
}

// CustomPromptFingerprint fingerprints project/user prompt templates that
// replace built-in stage prompts ("" when none are set).
func CustomPromptFingerprint(context map[string]string) string {
	var keys []string
	for key, value := range context {
		if strings.HasPrefix(key, "prompt.") && strings.TrimSpace(value) != "" {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		hash.Write([]byte(key + "\x00" + context[key] + "\x00"))
	}
	return "custom-" + hex.EncodeToString(hash.Sum(nil))[:12]
}
