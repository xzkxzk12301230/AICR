package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCodeSagGoASTInterproceduralTaint(t *testing.T) {
	root := t.TempDir()
	source := `package demo

import "os/exec"

func Handle(c *Context) {
	value := c.Query("cmd")
	run(value)
}

func run(input string) {
	exec.Command("sh", "-c", input)
}

type Context struct{}
func (c *Context) Query(name string) string { return "" }
`
	if err := os.WriteFile(filepath.Join(root, "handler.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}

	graph := buildCodeSagGraph(root, 0, 4)
	foundAST := false
	foundInterprocedural := false
	for _, event := range graph.Events {
		if event.Metadata["parser"] == "go/ast" {
			foundAST = true
			break
		}
	}
	for _, relation := range graph.Relations {
		if relation.Type == "interprocedural_taint" {
			foundInterprocedural = true
			break
		}
	}
	if !foundAST {
		t.Fatal("Go AST events were not added to Code-SAG")
	}
	if !foundInterprocedural {
		t.Fatalf("expected interprocedural taint relation, got %#v", graph.Relations)
	}
}
