package scan

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/aicr/platform/internal/models"
)

const candidateCodeBytes = 32 << 10
const candidateExcerptBytes = 4 << 10

func sourceMapFinding(f models.Finding) bool {
	return strings.HasSuffix(strings.ToLower(f.FilePath), ".map")
}

// Source maps are data containers, not executable functions. Secret/config/
// dependency evidence likewise does not need an invented source-to-sink chain.
func findingNeedsSourceFlow(f models.Finding) bool {
	return !sourceMapFinding(f) && !findingIsNonTaintToolIssue(f)
}

// Truncation is a retrieval limitation, never a complete credential match.
// Keep this check shared by presentation restoration and verification gates.
func findingToolExcerptIncomplete(f models.Finding) bool {
	var evidence struct {
		ContextTruncated bool `json:"context_truncated"`
	}
	_ = json.Unmarshal([]byte(f.EvidenceJSON), &evidence)
	if evidence.ContextTruncated {
		return true
	}
	var meta struct {
		Guard map[string]json.RawMessage `json:"normalization_resource_guard"`
	}
	_ = json.Unmarshal([]byte(f.FindingMetadata), &meta)
	return len(meta.Guard["code_snippet"]) > 0
}

func prefixBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// Stream to an exact line/column without allocating a whole minified line or
// embedded sourcesContent. The complete original remains in the source archive.
func boundedToolSourceLine(file string, line, column int) (string, bool) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxAuditableSourceBytes {
		return "", false
	}
	fd, err := os.Open(file)
	if err != nil {
		return "", false
	}
	defer fd.Close()
	r := bufio.NewReaderSize(io.LimitReader(fd, maxAuditableSourceBytes+1), 8192)
	wanted := max(1, line)
	start := max(0, column-1-256)
	var out strings.Builder
	current, offset := 1, 0
	for {
		part, readErr := r.ReadSlice('\n')
		if current == wanted {
			from := max(0, start-offset)
			if from < len(part) && out.Len() < candidateExcerptBytes {
				n := min(len(part)-from, candidateExcerptBytes-out.Len())
				out.Write(part[from : from+n])
			}
			offset += len(part)
			if out.Len() == candidateExcerptBytes || readErr != bufio.ErrBufferFull {
				return strings.ToValidUTF8(strings.TrimSuffix(out.String(), "\n"), "�"), start == 0 && offset <= candidateExcerptBytes && readErr != bufio.ErrBufferFull
			}
		}
		if readErr != nil && readErr != bufio.ErrBufferFull {
			return "", false
		}
		if readErr != bufio.ErrBufferFull {
			current++
			offset = 0
		}
		if current > wanted {
			return "", false
		}
	}
}

// Bound derived processing, not scan discovery. Preserve identity/location and
// fingerprints of full inputs, and record when an excerpt is insufficient.
func guardCandidateResources(f models.Finding) models.Finding {
	changes := map[string]interface{}{}
	capField := func(name string, value *string, limit int, jsonField bool) {
		if len(*value) <= limit {
			return
		}
		changes[name] = map[string]interface{}{"original_bytes": len(*value), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(*value)))}
		if jsonField {
			*value = "[]"
		} else {
			const marker = "\n[证据片段已截取，完整内容请核对原始文件]"
			*value = prefixBytes(*value, limit-len(marker)) + marker
		}
	}
	capField("function_code", &f.FunctionCode, candidateCodeBytes, false)
	capField("code_context", &f.CodeContext, candidateCodeBytes, false)
	capField("code_snippet", &f.CodeSnippet, candidateExcerptBytes, false)
	capField("data_flow", &f.DataFlow, candidateCodeBytes, false)
	capField("chain_nodes", &f.ChainNodes, 128<<10, true)
	capField("data_flow_path", &f.DataFlowPath, 128<<10, true)
	if !findingNeedsSourceFlow(f) {
		// Compatibility: detail clients display FunctionCode as an evidence
		// block too. Keep only the bounded exact tool excerpt, not a function.
		f.FunctionCode = f.CodeSnippet
		f.FunctionName = ""
		f.ClassName = ""
		f.Source = ""
		f.SourceVariable = ""
		f.Sink = ""
		f.ChainNodes = "[]"
		f.DataFlowPath = "[]"
		f.CodeContext = f.CodeSnippet
	}
	if len(changes) > 0 {
		meta := map[string]interface{}{}
		_ = json.Unmarshal([]byte(f.FindingMetadata), &meta)
		if meta == nil {
			meta = map[string]interface{}{}
		}
		prior, _ := meta["normalization_resource_guard"].(map[string]interface{})
		if prior == nil {
			prior = map[string]interface{}{}
		}
		for k, v := range changes {
			if _, exists := prior[k]; !exists {
				prior[k] = v
			}
		}
		meta["normalization_resource_guard"] = prior
		raw, _ := json.Marshal(meta)
		f.FindingMetadata = string(raw)
	}
	return f
}
