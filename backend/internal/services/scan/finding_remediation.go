package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aicr/platform/internal/models"
	"github.com/aicr/platform/internal/services/ai"
	"gorm.io/gorm"
)

func IsTemplateOrStaticResource(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jsp", ".jspx", ".sql", ".yarnrc", ".lock", ".md", ".txt", ".html", ".htm", ".ftl", ".twig", ".erb", ".vue":
		return true
	}
	return false
}

func isAuthorizationWeakness(finding models.Finding) bool {
	cwe := strings.ToUpper(finding.CWE)
	for _, target := range []string{"CWE-284", "CWE-285", "CWE-862", "CWE-639", "CWE-306", "CWE-287", "CWE-307"} {
		if strings.Contains(cwe, target) {
			return true
		}
	}
	text := strings.ToLower(finding.Title + " " + finding.Category + " " + finding.Description)
	for _, kw := range []string{"越权", "未授权", "鉴权", "权限", "idor", "bola", "broken access", "authorization"} {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

func injectRemediationAuthContext(root string, finding models.Finding, evidence *ai.RepositoryEvidence) *ai.RepositoryEvidence {
	if evidence == nil {
		evidence = &ai.RepositoryEvidence{}
	}
	if !isAuthorizationWeakness(finding) || strings.TrimSpace(root) == "" {
		return evidence
	}
	patterns := []string{
		"*UserBusinessService*",
		"*UserService*",
		"*RoleService*",
		"*BusinessConstants*",
		"*WebSecurityConfig*",
		"*adminAuth*",
		"*isValidAuthToken*",
		"*BaseService*",
	}
	seen := map[string]bool{}
	for _, ref := range evidence.References {
		seen[filepath.Base(ref.FilePath)] = true
	}
	addedCount := 0
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || addedCount >= 4 {
			return nil
		}
		name := info.Name()
		matched := false
		for _, pat := range patterns {
			if ok, _ := filepath.Match(pat, name); ok {
				matched = true
				break
			}
		}
		if !matched || seen[name] {
			return nil
		}
		code, reason := readAuditableSource(path)
		if reason != "" || len(code) == 0 || len(code) > 64<<10 {
			return nil
		}
		relPath, _ := filepath.Rel(root, path)
		if relPath == "" {
			relPath = name
		}
		relPath = filepath.ToSlash(relPath)
		evidence.References = append(evidence.References, ai.RepositorySourceReference{
			FilePath: relPath,
			Line:     1,
			EndLine:  len(strings.Split(string(code), "\n")),
			Code:     string(code),
			Kind:     "targeted_remediation_auth_context",
		})
		seen[name] = true
		addedCount++
		return nil
	})
	return evidence
}

const findingRemediationPolicy = "complete-source-replacement-v3-declaration-envelope"

func findingRemediationSource(finding models.Finding) (source ai.RemediationSource) {
	defer func() {
		if evidence := repositoryEvidenceFromMetadata(finding.FindingMetadata); evidence != nil {
			for _, ref := range evidence.References {
				if !ref.Truncated && ref.Code != "" {
					source.SupportingCode = append(source.SupportingCode, ref.Code)
				}
			}
		}
		for _, node := range findingFunctionArchive(finding).Nodes {
			if node.FunctionSourceStatus == "complete" {
				source.SupportingCode = append(source.SupportingCode, node.FunctionCode)
			}
		}
	}()
	finding, _ = PrepareFindingFunctionSources(finding, nil)
	if finding.FunctionSourceStatus == "complete" {
		return ai.RemediationSource{FilePath: finding.FilePath, Line: finding.FunctionStartLine, EndLine: finding.FunctionEndLine, Code: finding.FunctionCode, Complete: true}
	}
	var metadata struct {
		Source ai.RemediationSource `json:"remediation_source"`
	}
	_ = json.Unmarshal([]byte(finding.FindingMetadata), &metadata)
	if metadata.Source.Complete && metadata.Source.Line > 0 && finding.LineNumber >= metadata.Source.Line && finding.LineNumber <= metadata.Source.EndLine {
		// A repository display prefix is applied after source archival. The
		// archived content remains the same selected revision and original lines.
		metadata.Source.FilePath = finding.FilePath
		return metadata.Source
	}
	return ai.RemediationSource{FilePath: finding.FilePath}
}

func isRepairConfiguration(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".yaml", ".yml", ".toml", ".ini", ".properties", ".conf", ".xml", ".env":
		return true
	}
	return false
}

// Archive before repository prefixes and clone cleanup. A configuration is
// copied in full; source windows cannot masquerade as a replacement document.
func archiveFindingRepairSource(root string, finding models.Finding) models.Finding {
	finding = ArchiveFindingFunctionSources(root, finding)
	if !isRepairConfiguration(finding.FilePath) || isTrivyFinding(finding) {
		return finding
	}
	path, ok := resolveFindingPath(root, finding.FilePath)
	if !ok {
		return finding
	}
	code, reason := readAuditableSource(path)
	if reason != "" || len(code) == 0 || len(code) > 256<<10 {
		return finding
	}
	text := strings.ReplaceAll(string(code), "\r\n", "\n")
	source := ai.RemediationSource{FilePath: finding.FilePath, Line: 1, EndLine: len(strings.Split(text, "\n")), Code: text, Complete: true}
	metadata := findingMetadataObject(finding.FindingMetadata)
	metadata["remediation_source"] = source
	raw, _ := json.Marshal(metadata)
	finding.FindingMetadata = string(raw)
	return finding
}

func findingMetadataObject(raw string) map[string]interface{} {
	metadata := map[string]interface{}{}
	_ = json.Unmarshal([]byte(raw), &metadata)
	if metadata == nil {
		metadata = map[string]interface{}{}
	}
	return metadata
}

func storeFindingRemediation(finding models.Finding, result ai.FindingRemediation) models.Finding {
	metadata := findingMetadataObject(finding.FindingMetadata)
	metadata["remediation_policy"] = findingRemediationPolicy
	metadata["remediation"] = result
	raw, _ := json.Marshal(metadata)
	finding.FindingMetadata = string(raw)
	finding.FixCode, finding.FixDescription = result.FixCode, result.FixDescription
	return finding
}

// GenerateFindingRemediation changes presentation material only. A missing
// repair does not change or invalidate the independent security verdict.
func GenerateFindingRemediation(ctx context.Context, llm ai.LLMAdapter, root string, finding models.Finding) (models.Finding, ai.FindingRemediation, error) {
	if isTrivyFinding(finding) || !FindingIsFormal(finding) {
		result := ai.FindingRemediation{Status: "not_applicable", Reason: "Trivy 或尚未确认的候选不生成源码替换代码。"}
		return storeFindingRemediation(finding, result), result, nil
	}
	if IsTemplateOrStaticResource(finding.FilePath) {
		result := ai.FindingRemediation{Status: "not_applicable", Reason: "JSP/SQL 等模板或静态数据文件不适用独立函数源码替换，请参考修复建议人工整改。"}
		return storeFindingRemediation(finding, result), result, nil
	}
	if strings.TrimSpace(root) != "" {
		finding = archiveFindingRepairSource(root, finding)
	}
	source := findingRemediationSource(finding)
	findingInput := ai.FindingInput{
		CandidateID: finding.ID, FilePath: finding.FilePath, LineNumber: finding.LineNumber,
		Title: finding.Title, Category: finding.Category, CWE: finding.CWE, Scanner: finding.Scanner,
		Description: finding.Description, Suggestion: finding.Suggestion, VerificationReason: finding.VerificationReason,
		VerificationStatus: "confirmed", FunctionCode: source.Code, FixCode: finding.FixCode, FixDescription: finding.FixDescription,
	}
	findingInput.RepositoryEvidence = repositoryEvidenceFromMetadata(finding.FindingMetadata)
	if findingInput.RepositoryEvidence == nil {
		findingInput.RepositoryEvidence = &ai.RepositoryEvidence{}
	}
	for _, node := range findingFunctionArchive(finding).Nodes {
		if node.FunctionSourceStatus == "complete" {
			findingInput.RepositoryEvidence.References = append(findingInput.RepositoryEvidence.References, ai.RepositorySourceReference{FilePath: node.FilePath, Line: node.FunctionStartLine, EndLine: node.FunctionEndLine, Code: node.FunctionCode, Kind: "scanned_complete_function"})
		}
	}
	findingInput.RepositoryEvidence = injectRemediationAuthContext(root, finding, findingInput.RepositoryEvidence)
	// Prefer a source-derived, self-contained repair when one is available.
	if _, reason := ai.ValidateRemediationReplacement(source, findingInput.FixCode); reason != "" {
		findingInput.FixCode = sourceDerivedFixCode(finding.Category+" "+finding.CWE+" "+finding.Suggestion, source.Code)
	}
	result, err := ai.GenerateFindingRemediation(ctx, llm, findingInput, source)
	finding = storeFindingRemediation(finding, result)
	return finding, result, err
}

// Details never label a partial/unchanged legacy snippet as copyable fixed
// code. New metadata retains full replacement text alongside its source hash.
func PrepareFindingRemediationForDetail(finding models.Finding) models.Finding {
	if isTrivyFinding(finding) || !FindingIsFormal(finding) {
		finding.FixCode = ""
		return finding
	}
	source := findingRemediationSource(finding)
	var metadata struct {
		Remediation ai.FindingRemediation `json:"remediation"`
	}
	_ = json.Unmarshal([]byte(finding.FindingMetadata), &metadata)
	if metadata.Remediation.Status == "ready" {
		finding.FixCode, finding.FixDescription = metadata.Remediation.FixCode, metadata.Remediation.FixDescription
	}
	code, reason := ai.ValidateRemediationReplacement(source, finding.FixCode)
	if reason == "" {
		finding.FixCode = code
	} else {
		finding.FixCode = ""
	}
	return finding
}

func projectSourceRoot(project *models.Project) string {
	if project == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(project.RepoType)) {
	case "upload", "local":
		path := strings.TrimSpace(project.RepoURL)
		if path != "" {
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				return path
			}
		}
	}
	return ""
}

func eagerRemediationScope() string {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("AICR_EAGER_REMEDIATION_SCOPE")))
	switch raw {
	case "off", "false", "0", "none", "disabled":
		return "off"
	case "all", "full":
		return "all"
	default:
		return "high_critical"
	}
}

func isHighOrCriticalSeverityFinding(finding models.Finding) bool {
	sev := strings.ToLower(strings.TrimSpace(finding.Severity))
	return sev == "critical" || sev == "high"
}

func shouldEagerGenerateLLMRemediation(finding models.Finding, scope string) bool {
	if isTrivyFinding(finding) || !FindingIsFormal(finding) || IsTemplateOrStaticResource(finding.FilePath) {
		return false
	}
	switch scope {
	case "off":
		return false
	case "all":
		return true
	default:
		return isHighOrCriticalSeverityFinding(finding)
	}
}

func generateScanFindingRepairs(db *gorm.DB, task *models.ScanTask, findings []models.Finding) ([]models.Finding, error) {
	if task == nil || len(findings) == 0 {
		return findings, nil
	}
	rootPath := ""
	if db != nil && strings.TrimSpace(task.ProjectID) != "" {
		var project models.Project
		if err := db.First(&project, "id = ?", task.ProjectID).Error; err == nil {
			rootPath = projectSourceRoot(&project)
		}
	}
	ctx := ai.WithLLMTaskID(activeScanContext(task.ID), task.ID)
	scope := eagerRemediationScope()
	llmJobIndexes := make([]int, 0, len(findings))
	for index := range findings {
		if ctx.Err() != nil {
			return nil, errScanCancelled
		}
		if isTrivyFinding(findings[index]) || !FindingIsFormal(findings[index]) || IsTemplateOrStaticResource(findings[index].FilePath) {
			updated, _, _ := GenerateFindingRemediation(ctx, nil, rootPath, findings[index])
			findings[index] = updated
			continue
		}
		if !shouldEagerGenerateLLMRemediation(findings[index], scope) {
			updated, res, _ := GenerateFindingRemediation(ctx, nil, rootPath, findings[index])
			if res.Status != "ready" {
				deferred := ai.FindingRemediation{
					Status:   "deferred_on_demand",
					Reason:   "扫描收尾默认仅对 Critical/High 级别预生成修复代码；可在漏洞详情页按需一键生成。",
					FilePath: findings[index].FilePath,
					Line:     findings[index].LineNumber,
				}
				updated = storeFindingRemediation(updated, deferred)
			}
			findings[index] = updated
			continue
		}
		llmJobIndexes = append(llmJobIndexes, index)
	}
	if len(llmJobIndexes) == 0 {
		return findings, nil
	}
	runtime := remediationRuntimeConfig(db, task.UserID)
	var llm ai.LLMAdapter
	var tracked *ai.FatalLLMTrackingAdapter
	if ai.RuntimeConfigAvailable(runtime) {
		tracked = ai.NewFatalLLMTrackingAdapter(ai.NewAdapterWithRuntimeConfig(runtime))
		llm = tracked
	}
	progress, finish := startPreparationProgress(db, task, "remediation", "正在为高危已确认漏洞生成可复制修复代码", len(llmJobIndexes))
	defer finish()
	var processed atomic.Int64
	workers := remediationWorkerLimit(runtime, len(llmJobIndexes))
	jobs := make(chan int)
	var wait sync.WaitGroup
	for range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				requestCtx, cancel := context.WithTimeout(ctx, remediationFindingTimeout(runtime.Timeout))
				requestAdapter := llm
				if tracked != nil && tracked.FatalError() != nil {
					requestAdapter = nil
				}
				updated, _, _ := GenerateFindingRemediation(requestCtx, requestAdapter, rootPath, findings[index])
				cancel()
				findings[index] = updated
				progress(int(processed.Add(1)))
			}
		}()
	}
	for _, index := range llmJobIndexes {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return nil, errScanCancelled
		}
	}
	close(jobs)
	wait.Wait()
	if ctx.Err() != nil || activeScanCancelled(task) {
		return nil, errScanCancelled
	}
	return findings, nil
}

// remediationRuntimeConfig derives post-scan remediation settings from the
// Agent runtime configuration so remediation never reads the uncapped generic
// LLM_CONCURRENCY limit or overwrites an active scan's shared provider limiter.
func remediationRuntimeConfig(db *gorm.DB, userID string) ai.RuntimeConfig {
	runtime := ai.AgentRuntimeConfig(ai.EffectiveRuntimeConfig(db, userID))
	if runtime.AnalyzerModel != "" {
		runtime.Model = runtime.AnalyzerModel
	}
	runtime.PreserveSharedLimits = true
	runtime.AdapterMaxConcurrent = remediationConcurrencyCap(runtime)
	return runtime
}

func remediationConcurrencyCap(runtime ai.RuntimeConfig) int {
	agentCap := runtime.Concurrent
	if agentCap <= 0 {
		agentCap = 1
	}
	return min(4, agentCap)
}

func remediationWorkerLimit(runtime ai.RuntimeConfig, jobCount int) int {
	if jobCount <= 0 {
		return 0
	}
	capLimit := remediationConcurrencyCap(runtime)
	workers := max(runtime.PerTaskBurst, runtime.PerTaskConcurrent)
	if workers < 1 {
		workers = runtime.Concurrent
	}
	if workers < 1 {
		workers = 1
	}
	return min(jobCount, max(1, min(workers, capLimit)))
}

// One finding's remediation may need an escalated retry, and a single reply
// near 32K tokens can take longer than the former fixed 5 minutes once the
// request timeout allows up to 1200 s (2026-10-14: two remediations were cut
// 93 s and 100 s into their last call). Give each finding one full request
// timeout plus the former allowance.
func remediationFindingTimeout(requestTimeoutSeconds int) time.Duration {
	return 5*time.Minute + time.Duration(max(0, requestTimeoutSeconds))*time.Second
}
