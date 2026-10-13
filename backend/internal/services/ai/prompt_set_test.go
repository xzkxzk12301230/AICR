package ai

import (
	"strings"
	"testing"
)

func TestPromptSetVersionIsStableAndCoversEmbeddedPrompts(t *testing.T) {
	version := PromptSetVersion()
	if !strings.HasPrefix(version, "prompts-") || len(version) != len("prompts-")+12 || PromptSetVersion() != version {
		t.Fatalf("version=%q", version)
	}
	for _, text := range []string{blindConfirmationInstruction, verificationDecisionFieldContract, strictTaintVerificationInstruction(), intrinsicVerificationInstruction(), fixReviewInstruction} {
		if strings.TrimSpace(text) == "" || strings.HasSuffix(text, "\n") {
			t.Fatal("embedded prompts load without the file's trailing newline")
		}
	}
	if !strings.Contains(intrinsicVerificationInstruction(), storageVerificationInstruction) {
		t.Fatal("intrinsic contract still appends the storage contract")
	}
}

func TestCustomPromptFingerprint(t *testing.T) {
	if CustomPromptFingerprint(map[string]string{"output_language": "zh-CN"}) != "" {
		t.Fatal("no custom prompt templates, no fingerprint")
	}
	a := CustomPromptFingerprint(map[string]string{"prompt.analyzer": "x"})
	b := CustomPromptFingerprint(map[string]string{"prompt.analyzer": "y"})
	if a == "" || a == b {
		t.Fatalf("a=%q b=%q", a, b)
	}
}
