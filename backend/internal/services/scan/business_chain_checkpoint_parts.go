package scan

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
)

const businessSummaryPartsVersion = "business-summary-target-groups-gzip-parts-v4-script-entries"
const businessSummaryInlineLimit = 256 * 1024
const businessSummaryPartLimit = 64 * 1024
const businessSummaryPartsPhase = "business_summary_parts"
const businessSummaryManifestPhase = "business_summary_manifest"

type businessSummaryPart struct {
	Version           string `json:"version"`
	SourceFingerprint string `json:"source_fingerprint"`
	BatchIndex        int    `json:"batch_index"`
	PartIndex         int    `json:"part_index"`
	Data              []byte `json:"gzip_fragment_base64"`
}

type businessSummaryManifest struct {
	Version           string `json:"version"`
	SourceFingerprint string `json:"source_fingerprint"`
	BatchIndex        int    `json:"batch_index"`
	PartTotal         int    `json:"part_total"`
	PayloadSHA256     string `json:"payload_sha256"`
}

type businessSummaryNormalizedCall struct {
	Call           ai.FunctionSecurityCall `json:"call"`
	TargetGroupRef string                  `json:"target_group_ref,omitempty"`
}
type businessSummaryNormalizedFunction struct {
	Summary ai.FunctionSecuritySummary      `json:"summary"`
	Calls   []businessSummaryNormalizedCall `json:"calls,omitempty"`
}
type businessSummaryNormalizedPayload struct {
	Version           string                              `json:"version"`
	Policy            string                              `json:"policy"`
	SourceFingerprint string                              `json:"source_fingerprint"`
	NavigationOnly    bool                                `json:"navigation_only"`
	Summaries         []businessSummaryNormalizedFunction `json:"summaries"`
	TargetGroups      map[string][]string                 `json:"target_groups"`
}

var errBusinessSummaryNeedsParts = errors.New("business summary exceeds inline window")

type businessSummaryProbe struct {
	bytes.Buffer
	limit int
}

func (w *businessSummaryProbe) Write(data []byte) (int, error) {
	limit := w.limit
	if limit <= 0 {
		limit = businessSummaryInlineLimit
	}
	if w.Len()+len(data) > limit {
		return 0, errBusinessSummaryNeedsParts
	}
	return w.Buffer.Write(data)
}

// Large snapshots store each repeated target set once. Their normalized JSON
// is then compressed/fragmented without any aggregate encoding buffer. On
// reassembly calls share the group's slice again rather than expanding every
// repeated Targets array from a many-gigabyte denormalized JSON document.
func writeBusinessSummaryCheckpoint(batch int, fingerprint string, state interface{}, appendRow func(string, int, string) error) error {
	var probe businessSummaryProbe
	if err := streamBenchmarkJSON(&probe, state); err == nil {
		return appendRow("business_function_summaries", batch, probe.String())
	} else if !errors.Is(err, errBusinessSummaryNeedsParts) {
		return err
	}
	payload, err := normalizeBusinessSummaryPayload(fingerprint, state)
	if err != nil {
		return err
	}
	parts := &businessSummaryChunkWriter{appendRow: appendRow, batch: batch, fingerprint: fingerprint}
	compressor := gzip.NewWriter(parts)
	hash := sha256.New()
	if err := streamBenchmarkJSON(io.MultiWriter(compressor, hash), payload); err != nil {
		_ = compressor.Close()
		return err
	}
	if err := compressor.Close(); err != nil {
		return err
	}
	if err := parts.flush(); err != nil {
		return err
	}
	manifest := businessSummaryManifest{Version: businessSummaryPartsVersion, SourceFingerprint: fingerprint, BatchIndex: batch, PartTotal: parts.count, PayloadSHA256: fmt.Sprintf("%x", hash.Sum(nil))}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return appendRow(businessSummaryManifestPhase, batch, string(raw))
}

func normalizeBusinessSummaryPayload(fingerprint string, state interface{}) (businessSummaryNormalizedPayload, error) {
	object, ok := state.(map[string]interface{})
	if !ok {
		return businessSummaryNormalizedPayload{}, fmt.Errorf("invalid summary checkpoint payload")
	}
	summaries, ok := object["summaries"].([]ai.FunctionSecuritySummary)
	if !ok {
		return businessSummaryNormalizedPayload{}, fmt.Errorf("missing summary checkpoint functions")
	}
	payload := businessSummaryNormalizedPayload{Version: businessSummaryPartsVersion, SourceFingerprint: fingerprint, NavigationOnly: true, TargetGroups: map[string][]string{}}
	payload.Policy, _ = object["policy"].(string)
	type sliceKey struct {
		pointer uintptr
		length  int
	}
	shared := map[sliceKey]string{}
	for _, summary := range summaries {
		normalized := businessSummaryNormalizedFunction{Summary: summary}
		normalized.Summary.Calls = nil
		for _, call := range summary.Calls {
			item := businessSummaryNormalizedCall{Call: call}
			item.Call.Targets = nil
			if call.Targets != nil {
				key := sliceKey{reflect.ValueOf(call.Targets).Pointer(), len(call.Targets)}
				ref, cached := shared[key]
				if !cached {
					ref = fmt.Sprintf("%x", []byte(businessChainTargetSetKey(call.Targets)))
					if existing, found := payload.TargetGroups[ref]; found && !reflect.DeepEqual(existing, call.Targets) {
						return payload, fmt.Errorf("business target-group identity collision")
					}
					payload.TargetGroups[ref] = call.Targets
					shared[key] = ref
				}
				item.TargetGroupRef = ref
			}
			normalized.Calls = append(normalized.Calls, item)
		}
		payload.Summaries = append(payload.Summaries, normalized)
	}
	return payload, nil
}

type businessSummaryChunkWriter struct {
	appendRow    func(string, int, string) error
	batch, count int
	fingerprint  string
	buffer       bytes.Buffer
}

func (w *businessSummaryChunkWriter) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		n := min(len(data), businessSummaryPartLimit-w.buffer.Len())
		_, _ = w.buffer.Write(data[:n])
		data, written = data[n:], written+n
		if w.buffer.Len() == businessSummaryPartLimit {
			if err := w.flush(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (w *businessSummaryChunkWriter) flush() error {
	if w.buffer.Len() == 0 {
		return nil
	}
	part := businessSummaryPart{Version: businessSummaryPartsVersion, SourceFingerprint: w.fingerprint, BatchIndex: w.batch, PartIndex: w.count, Data: w.buffer.Bytes()}
	raw, err := json.Marshal(part)
	if err != nil {
		return err
	}
	if err := w.appendRow(businessSummaryPartsPhase, w.batch, string(raw)); err != nil {
		return err
	}
	w.count++
	w.buffer.Reset()
	return nil
}

// Reassembly is lossless and validates all fragments, source binding and the
// original payload hash. It accepts legacy rows too. Audit-result checkpoints
// are independent and keep their existing format.
func reassembleBusinessChainSummaries(rows []models.AgentCheckpoint) ([]ai.FunctionSecuritySummary, error) {
	type batch struct {
		legacy   string
		manifest *businessSummaryManifest
		parts    map[int]string
	}
	groups := map[int]*batch{}
	group := func(index int) *batch {
		if groups[index] == nil {
			groups[index] = &batch{parts: map[int]string{}}
		}
		return groups[index]
	}
	for _, row := range rows {
		switch row.Phase {
		case "business_function_summaries":
			b := group(row.Iteration)
			if b.legacy != "" {
				return nil, fmt.Errorf("duplicate legacy business summary batch %d", row.Iteration)
			}
			b.legacy = row.StateJSON
		case businessSummaryPartsPhase:
			var header struct {
				Version    string `json:"version"`
				BatchIndex int    `json:"batch_index"`
				PartIndex  int    `json:"part_index"`
			}
			if err := json.Unmarshal([]byte(row.StateJSON), &header); err != nil {
				return nil, err
			}
			if header.Version != businessSummaryPartsVersion || header.BatchIndex != row.Iteration || header.PartIndex < 0 {
				return nil, fmt.Errorf("invalid business summary fragment header")
			}
			b := group(header.BatchIndex)
			if _, exists := b.parts[header.PartIndex]; exists {
				return nil, fmt.Errorf("duplicate business summary fragment")
			}
			b.parts[header.PartIndex] = row.StateJSON
		case businessSummaryManifestPhase:
			var manifest businessSummaryManifest
			if err := json.Unmarshal([]byte(row.StateJSON), &manifest); err != nil {
				return nil, err
			}
			_, hashError := hex.DecodeString(manifest.PayloadSHA256)
			if manifest.Version != businessSummaryPartsVersion || manifest.BatchIndex != row.Iteration || manifest.BatchIndex < 0 || manifest.PartTotal < 1 || len(manifest.PayloadSHA256) != 64 || hashError != nil {
				return nil, fmt.Errorf("invalid business summary manifest")
			}
			b := group(manifest.BatchIndex)
			if b.manifest != nil {
				return nil, fmt.Errorf("duplicate business summary manifest")
			}
			b.manifest = &manifest
		}
	}
	indices := make([]int, 0, len(groups))
	for index := range groups {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	var summaries []ai.FunctionSecuritySummary
	for _, index := range indices {
		b := groups[index]
		var source io.Reader
		var hashReader io.Reader
		var expected string
		var fingerprint string
		var closer io.Closer
		if b.legacy != "" {
			if b.manifest != nil || len(b.parts) != 0 {
				return nil, fmt.Errorf("mixed business summary encodings")
			}
			source = bytes.NewBufferString(b.legacy)
		} else {
			if b.manifest == nil || len(b.parts) != b.manifest.PartTotal {
				return nil, fmt.Errorf("incomplete business summary fragments")
			}
			fragments := make([]string, b.manifest.PartTotal)
			for i := range fragments {
				var found bool
				fragments[i], found = b.parts[i]
				if !found {
					return nil, fmt.Errorf("missing business summary fragment %d", i)
				}
			}
			compressed := &businessSummaryFragmentReader{rows: fragments, batch: index, fingerprint: b.manifest.SourceFingerprint}
			reader, err := gzip.NewReader(compressed)
			if err != nil {
				return nil, err
			}
			source, closer = reader, reader
			expected, fingerprint = b.manifest.PayloadSHA256, b.manifest.SourceFingerprint
		}
		hash := sha256.New()
		hashReader = io.TeeReader(source, hash)
		decoder := json.NewDecoder(hashReader)
		var restored []ai.FunctionSecuritySummary
		var sourceFingerprint string
		var err error
		if b.legacy != "" {
			var payload struct {
				SourceFingerprint string                       `json:"source_fingerprint"`
				Summaries         []ai.FunctionSecuritySummary `json:"summaries"`
			}
			err = decoder.Decode(&payload)
			restored, sourceFingerprint = payload.Summaries, payload.SourceFingerprint
		} else {
			var payload businessSummaryNormalizedPayload
			payload, err = decodeNormalizedBusinessSummary(decoder)
			if err == nil && payload.Version != businessSummaryPartsVersion {
				err = fmt.Errorf("invalid normalized summary version")
			}
			if err == nil {
				for _, item := range payload.Summaries {
					summary := item.Summary
					for _, normalized := range item.Calls {
						call := normalized.Call
						if normalized.TargetGroupRef != "" {
							var found bool
							call.Targets, found = payload.TargetGroups[normalized.TargetGroupRef]
							if !found {
								err = fmt.Errorf("missing business summary target group")
								break
							}
						}
						summary.Calls = append(summary.Calls, call)
					}
					if err != nil {
						break
					}
					restored = append(restored, summary)
				}
			}
			sourceFingerprint = payload.SourceFingerprint
		}
		if err == nil {
			var extra interface{}
			if next := decoder.Decode(&extra); next != io.EOF {
				err = fmt.Errorf("business summary payload has trailing content: %v", next)
			}
		}
		if closer != nil {
			_ = closer.Close()
		}
		if err != nil {
			return nil, err
		}
		if expected != "" && (fmt.Sprintf("%x", hash.Sum(nil)) != expected || sourceFingerprint != fingerprint) {
			return nil, fmt.Errorf("business summary payload hash/source mismatch")
		}
		summaries = append(summaries, restored...)
	}
	return summaries, nil
}

// Decoder.Decode buffers its complete JSON value internally. Walk the large
// normalized containers with Token instead, decoding only bounded function
// headers/calls and scalar target IDs. Equal IDs share strings across groups.
func decodeNormalizedBusinessSummary(decoder *json.Decoder) (businessSummaryNormalizedPayload, error) {
	var payload businessSummaryNormalizedPayload
	delimiter := func(want json.Delim) error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token != want {
			return fmt.Errorf("invalid normalized summary delimiter")
		}
		return nil
	}
	name := func() (string, error) {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		text, ok := token.(string)
		if !ok {
			return "", fmt.Errorf("invalid normalized summary field")
		}
		return text, nil
	}
	if err := delimiter('{'); err != nil {
		return payload, err
	}
	stringsByID := map[string]string{}
	for decoder.More() {
		field, err := name()
		if err != nil {
			return payload, err
		}
		switch field {
		case "version":
			err = decoder.Decode(&payload.Version)
		case "policy":
			err = decoder.Decode(&payload.Policy)
		case "source_fingerprint":
			err = decoder.Decode(&payload.SourceFingerprint)
		case "navigation_only":
			err = decoder.Decode(&payload.NavigationOnly)
		case "summaries":
			if err = delimiter('['); err != nil {
				break
			}
			for decoder.More() {
				var item businessSummaryNormalizedFunction
				if err = delimiter('{'); err != nil {
					break
				}
				for decoder.More() {
					var key string
					key, err = name()
					if err != nil {
						break
					}
					switch key {
					case "summary":
						err = decoder.Decode(&item.Summary)
						if err == nil && len(item.Summary.Calls) > 0 {
							err = fmt.Errorf("inline calls in normalized summary header")
						}
					case "calls":
						if err = delimiter('['); err != nil {
							break
						}
						for decoder.More() {
							var call businessSummaryNormalizedCall
							if err = decoder.Decode(&call); err != nil {
								break
							}
							if call.Call.Targets != nil {
								err = fmt.Errorf("inline targets in normalized call")
								break
							}
							item.Calls = append(item.Calls, call)
						}
						if err == nil {
							err = delimiter(']')
						}
					default:
						err = fmt.Errorf("unknown normalized function field %s", key)
					}
					if err != nil {
						break
					}
				}
				if err != nil {
					break
				}
				if err = delimiter('}'); err != nil {
					break
				}
				payload.Summaries = append(payload.Summaries, item)
			}
			if err == nil {
				err = delimiter(']')
			}
		case "target_groups":
			payload.TargetGroups = map[string][]string{}
			if err = delimiter('{'); err != nil {
				break
			}
			for decoder.More() {
				var key string
				key, err = name()
				if err != nil {
					break
				}
				if _, duplicate := payload.TargetGroups[key]; duplicate {
					err = fmt.Errorf("duplicate business target group")
					break
				}
				if err = delimiter('['); err != nil {
					break
				}
				targets := []string{}
				for decoder.More() {
					var target string
					if err = decoder.Decode(&target); err != nil {
						break
					}
					if existing, found := stringsByID[target]; found {
						target = existing
					} else {
						stringsByID[target] = target
					}
					targets = append(targets, target)
				}
				if err != nil {
					break
				}
				if err = delimiter(']'); err != nil {
					break
				}
				payload.TargetGroups[key] = targets
			}
			if err == nil {
				err = delimiter('}')
			}
		default:
			err = fmt.Errorf("unknown normalized summary field %s", field)
		}
		if err != nil {
			return payload, err
		}
	}
	if err := delimiter('}'); err != nil {
		return payload, err
	}
	return payload, nil
}

// Decode only the current compressed chunk, rather than making a second
// aggregate copy of all stored base64 fragments during reassembly.
type businessSummaryFragmentReader struct {
	rows         []string
	index, batch int
	fingerprint  string
	current      *bytes.Reader
}

func (r *businessSummaryFragmentReader) Read(data []byte) (int, error) {
	for r.current == nil || r.current.Len() == 0 {
		if r.index >= len(r.rows) {
			return 0, io.EOF
		}
		var part businessSummaryPart
		if err := json.Unmarshal([]byte(r.rows[r.index]), &part); err != nil {
			return 0, err
		}
		if part.Version != businessSummaryPartsVersion || part.SourceFingerprint != r.fingerprint || part.BatchIndex != r.batch || part.PartIndex != r.index || len(part.Data) > businessSummaryPartLimit {
			return 0, fmt.Errorf("business summary fragment source/order/size mismatch")
		}
		r.current = bytes.NewReader(part.Data)
		r.index++
	}
	return r.current.Read(data)
}
