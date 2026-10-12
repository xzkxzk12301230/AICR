package scan

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aicr/platform/internal/models"
)

func TestNormalizeFindingChainNodeForStorageKeepsPathAndCapsLabels(t *testing.T) {
	path := "src/" + strings.Repeat("目录/", 180) + "handler.go"
	node := models.FindingChainNode{
		NodeKey:  strings.Repeat("节点", 500),
		Role:     strings.Repeat("传播", 50),
		Name:     strings.Repeat("危险函数", 100),
		FilePath: path,
		Source:   strings.Repeat("扫描器", 50),
	}

	normalizeFindingChainNodeForStorage(&node)

	if node.FilePath != path {
		t.Fatal("source file identity was truncated")
	}
	for field, value := range map[string]struct {
		text string
		max  int
	}{
		"node_key": {node.NodeKey, 700},
		"role":     {node.Role, 60},
		"name":     {node.Name, 300},
		"source":   {node.Source, 80},
	} {
		if !utf8.ValidString(value.text) || utf8.RuneCountInString(value.text) > value.max {
			t.Fatalf("%s exceeded its UTF-8 storage contract", field)
		}
	}
}
