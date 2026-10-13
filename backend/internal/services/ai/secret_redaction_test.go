package ai

import (
	"context"
	"strings"
	"testing"
)

func TestRedactSecretsReplacesValuesAndKeepsShape(t *testing.T) {
	source := strings.Join([]string{
		`Line Cfg.java:1 | String awsKey = "AKIAIOSFODNN7EXAMPLE";`,
		`Line Cfg.java:2 | String password = "Xk9#mQ2!vR7$pL4w";`,
		`Line Cfg.java:3 | String password = "${DB_PASSWORD}";`,
		`Line Cfg.java:4 | url = "postgres://app:S3cr3tPassw0rd@db:5432/app"`,
		`Line Cfg.java:5 | token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"`,
		`Line Cfg.java:6 | -----BEGIN RSA PRIVATE KEY-----`,
		`Line Cfg.java:7 | MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun`,
		`Line Cfg.java:8 | -----END RSA PRIVATE KEY-----`,
		`Line Cfg.java:9 | String label = "password";`,
	}, "\n")
	redaction := &SecretRedaction{}
	redacted := redaction.RedactSecrets(source)
	for _, secret := range []string{"AKIAIOSFODNN7EXAMPLE", "Xk9#mQ2!vR7$pL4w", "S3cr3tPassw0rd", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q left in outbound text:\n%s", secret, redacted)
		}
	}
	for _, kept := range []string{"${DB_PASSWORD}", `String label = "password";`, "Line Cfg.java:6 | -----BEGIN RSA PRIVATE KEY-----", "[[AICR_SECRET:aws_access_key:len=20:", "[[AICR_SECRET:credential:len=16:"} {
		if !strings.Contains(redacted, kept) {
			t.Fatalf("expected %q in redacted text:\n%s", kept, redacted)
		}
	}
	if strings.Count(redacted, "\n") != strings.Count(source, "\n") {
		t.Fatal("line structure changed")
	}
	if redaction.Restore(redacted) != source {
		t.Fatalf("restore must reproduce the original text:\n%s", redaction.Restore(redacted))
	}
	if invented := "[[AICR_SECRET:credential:len=3:deadbeef]]"; redaction.Restore(invented) != invented {
		t.Fatal("unknown placeholders must be left alone")
	}
}

type recordingLLM struct {
	received []Message
	reply    string
}

func (r *recordingLLM) Chat(_ context.Context, messages []Message) (string, error) {
	r.received = messages
	return r.reply, nil
}

func (r *recordingLLM) ChatStream(_ context.Context, messages []Message, onChunk func(string)) error {
	r.received = messages
	for i := 0; i < len(r.reply); i += 7 {
		end := i + 7
		if end > len(r.reply) {
			end = len(r.reply)
		}
		onChunk(r.reply[i:end])
	}
	return nil
}

func (r *recordingLLM) Name() string { return "recording" }

func TestBudgetedAdapterRedactsOutboundAndRestoresReply(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	base := &recordingLLM{}
	adapter := NewBudgetedAdapter(base, RuntimeConfig{ContextWindow: 32768, MaxTokens: 4096})
	messages := []Message{{Role: "user", Content: `Line A.java:3 | String key = "` + secret + `";`}}

	// The model quotes the placeholder it saw; the caller gets the original.
	placeholder := (&SecretRedaction{}).RedactSecrets(secret)
	base.reply = `{"evidence":"String key = \"` + placeholder + `\";"}`
	reply, err := adapter.Chat(context.Background(), messages)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range base.received {
		if strings.Contains(message.Content, secret) {
			t.Fatalf("provider received the secret: %+v", base.received)
		}
	}
	if !strings.Contains(base.received[0].Content, "AICR_SECRET") {
		t.Fatal("policy must explain the placeholders")
	}
	if !strings.Contains(reply, secret) || strings.Contains(reply, "AICR_SECRET") {
		t.Fatalf("reply not restored: %s", reply)
	}

	var streamed strings.Builder
	if err := adapter.ChatStream(context.Background(), messages, func(chunk string) { streamed.WriteString(chunk) }); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(streamed.String(), secret) || strings.Contains(streamed.String(), "AICR_SECRET") {
		t.Fatalf("streamed reply not restored across chunk boundaries: %s", streamed.String())
	}
}
