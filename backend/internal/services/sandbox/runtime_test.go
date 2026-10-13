package sandbox

import (
	"strings"
	"testing"
)

func TestSandboxRuntimeSelection(t *testing.T) {
	m := &Manager{config: Config{Image: "aicr/sandbox:test", NetworkMode: "none", User: "1000:1000"}}
	if args := strings.Join(m.buildRunPrefix("/workspace", nil, "", false), " "); strings.Contains(args, "--runtime") {
		t.Fatalf("default runtime must not pass --runtime: %s", args)
	}
	m.config.Runtime = "runsc"
	if args := strings.Join(m.buildRunPrefix("/workspace", nil, "", false), " "); !strings.Contains(args, "--runtime runsc") {
		t.Fatalf("configured runtime missing: %s", args)
	}
	if m.config.execRuntime() != "runsc" {
		t.Fatal("exec runtime must default to the sandbox runtime")
	}
	m.config.ExecRuntime = "kata"
	if m.config.execRuntime() != "kata" {
		t.Fatal("exec runtime override ignored")
	}
	if args := strings.Join(m.buildRunPrefixWithRuntime("/workspace", nil, "", false, "bad;runtime"), " "); strings.Contains(args, "--runtime") {
		t.Fatalf("invalid runtime name must never reach docker: %s", args)
	}
}

func TestUntrustedCodeBlockedWhenExecRuntimeMissing(t *testing.T) {
	m := &Manager{config: Config{Image: "aicr/sandbox:test", NetworkMode: "none", ExecRuntime: "runsc"}, available: true, execError: "Docker runtime \"runsc\" is not installed"}
	result := m.ExecuteUntrustedCode(t.Context(), "echo hi", "", 30)
	if result.ExitCode != -1 || !strings.Contains(result.Error, "runsc") {
		t.Fatalf("code execution must fail closed: %+v", result)
	}
}
