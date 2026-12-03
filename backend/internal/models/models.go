// Package models 定义所有数据模型
package models

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Base 基础模型，包含通用字段
type Base struct {
	// UUIDs are assigned in BeforeCreate so PostgreSQL does not need
	// database-side UUID functions or extensions to create application rows.
	ID        string         `gorm:"type:uuid;primaryKey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
}

// BeforeCreate 自动生成 UUID
func (b *Base) BeforeCreate(tx *gorm.DB) error {
	if b.ID == "" {
		b.ID = uuid.New().String()
	}
	return nil
}

func defaultJSONObject(value string) string {
	return normalizePostgresJSON(value, true)
}

func defaultJSONArray(value string) string {
	return normalizePostgresJSON(value, false)
}

func validUTF8Text(value string) string {
	// PostgreSQL text and jsonb reject U+0000 even though it is valid UTF-8.
	// Source files can legitimately contain NUL bytes (generated/binary-like
	// files), so persistence hooks must strip them instead of dropping a whole
	// finding or checkpoint.
	return strings.ReplaceAll(strings.ToValidUTF8(value, "\uFFFD"), "\x00", "")
}

func normalizePostgresJSON(value string, wantObject bool) string {
	fallback := "[]"
	if wantObject {
		fallback = "{}"
	}
	trimmed := strings.TrimSpace(validUTF8Text(value))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return fallback
	}

	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	var decoded interface{}
	if err := decoder.Decode(&decoded); err != nil {
		return fallback
	}
	switch decoded.(type) {
	case map[string]interface{}:
		if !wantObject {
			return fallback
		}
	case []interface{}:
		if wantObject {
			return fallback
		}
	default:
		return fallback
	}

	raw, err := json.Marshal(sanitizePostgresJSONValue(decoded))
	if err != nil {
		return fallback
	}
	return string(raw)
}

func sanitizePostgresJSONValue(value interface{}) interface{} {
	switch typed := value.(type) {
	case string:
		return validUTF8Text(typed)
	case []interface{}:
		for i := range typed {
			typed[i] = sanitizePostgresJSONValue(typed[i])
		}
		return typed
	case map[string]interface{}:
		sanitized := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			sanitized[validUTF8Text(key)] = sanitizePostgresJSONValue(item)
		}
		return sanitized
	default:
		return value
	}
}

func limitedUTF8Text(value string, maxRunes int) string {
	value = validUTF8Text(value)
	runes := []rune(value)
	if maxRunes > 0 && len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return value
}

// Role 角色枚举
const (
	RoleSuperAdmin = "super_admin" // 超级管理员：所有权限
	RoleDeptAdmin  = "dept_admin"  // 部门管理员：系统设置+成员管理
	RoleMember     = "member"      // 普通成员：项目+扫描+查看结果
	RoleAuditor    = "auditor"     // 审计员：操作/日志审计（全局只读），漏洞仅看统计
	// RoleSecurityOfficer 安全运营：查看全部项目/漏洞/报告并做漏洞审计，不能改项目、发起扫描或改配置
	RoleSecurityOfficer = "security_officer"
)

// IsValidRole reports whether role is one of the defined roles.
func IsValidRole(role string) bool {
	switch role {
	case RoleSuperAdmin, RoleDeptAdmin, RoleMember, RoleAuditor, RoleSecurityOfficer:
		return true
	}
	return false
}

// User 用户模型
type User struct {
	Base
	Email          string  `gorm:"uniqueIndex;size:255;not null" json:"email"`
	Username       string  `gorm:"uniqueIndex;size:100;not null" json:"username"`
	HashedPassword string  `gorm:"size:255" json:"-"`
	FullName       string  `gorm:"size:100" json:"full_name"`
	Phone          string  `gorm:"size:20" json:"phone"`
	AvatarURL      string  `gorm:"size:500" json:"avatar_url"`
	Role           string  `gorm:"size:20;default:member;index" json:"role"`
	DepartmentID   *string `gorm:"type:uuid;index" json:"department_id"`
	IsActive       bool    `gorm:"default:false" json:"is_active"`
	IsLDAP         bool    `gorm:"default:false" json:"is_ldap"`

	// 双因素认证
	TOTPSecret      string `gorm:"size:255" json:"-"`
	TOTPEnabled     bool   `gorm:"default:false" json:"totp_enabled"`
	Email2FAEnabled bool   `gorm:"default:false" json:"email_2fa_enabled"`

	// OAuth 关联
	GoogleSub    string `gorm:"size:255;index" json:"-"`
	MicrosoftSub string `gorm:"size:255;index" json:"-"`

	// CI/CD API Token
	APITokens []APIToken `gorm:"foreignKey:UserID" json:"api_tokens,omitempty"`

	// 关联
	Department *Department `gorm:"foreignKey:DepartmentID" json:"department,omitempty"`
}

// TableName 表名
func (User) TableName() string { return "users" }

// Department 部门模型
type Department struct {
	Base
	Name        string  `gorm:"size:100;not null" json:"name"`
	Description string  `gorm:"size:500" json:"description"`
	ParentID    *string `gorm:"type:uuid;index" json:"parent_id"`
	ManagerID   *string `gorm:"type:uuid;index" json:"manager_id"`

	Manager *Department `gorm:"foreignKey:ParentID" json:"parent,omitempty"`
	Users   []User      `gorm:"foreignKey:DepartmentID" json:"users,omitempty"`
}

func (Department) TableName() string { return "departments" }

// APIToken CI/CD API 令牌
type APIToken struct {
	Base
	UserID      string     `gorm:"type:uuid;index;not null" json:"user_id"`
	Name        string     `gorm:"size:100" json:"name"`
	TokenHash   string     `gorm:"size:255;uniqueIndex;not null" json:"-"`
	TokenPrefix string     `gorm:"size:20;index" json:"token_prefix"` // 前8位用于识别
	LastUsedAt  *time.Time `json:"last_used_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Scopes      string     `gorm:"type:jsonb;default:'[]'" json:"-"`
	IsActive    bool       `gorm:"default:true" json:"is_active"`
	// ProjectIDs limits the token to these projects (JSON array); an empty
	// array keeps the token's reach equal to its owner's project access.
	ProjectIDs string `gorm:"type:jsonb;default:'[]'" json:"-"`
	// LineageID is shared by a token and the tokens rotated from it, so
	// callbacks registered by one generation stay manageable by the next.
	LineageID     string  `gorm:"size:40;index" json:"lineage_id"`
	RotatedFromID *string `gorm:"type:uuid" json:"rotated_from_id,omitempty"`

	User *User `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (APIToken) TableName() string { return "api_tokens" }

// Project 项目模型
type Project struct {
	Base
	Name         string  `gorm:"size:200;not null" json:"name"`
	Description  string  `gorm:"text" json:"description"`
	RepoType     string  `gorm:"size:20" json:"repo_type"` // github, gitlab, gitea, upload, local
	RepoURL      string  `gorm:"size:500" json:"repo_url"`
	RepoBranch   string  `gorm:"size:100;default:main" json:"repo_branch"`
	SSHCredID    *string `gorm:"type:uuid" json:"ssh_cred_id"`
	OwnerID      string  `gorm:"type:uuid;index;not null" json:"owner_id"`
	DepartmentID *string `gorm:"type:uuid;index" json:"department_id"`
	Language     string  `gorm:"size:50" json:"language"`
	Status       string  `gorm:"size:20;default:active" json:"status"`
	LastScanID   *string `gorm:"type:uuid" json:"last_scan_id"`

	Owner        *User               `gorm:"foreignKey:OwnerID" json:"owner,omitempty"`
	Department   *Department         `gorm:"foreignKey:DepartmentID" json:"department,omitempty"`
	ScanTasks    []ScanTask          `gorm:"foreignKey:ProjectID" json:"scan_tasks,omitempty"`
	SSHCred      *SSHCred            `gorm:"foreignKey:SSHCredID" json:"ssh_cred,omitempty"`
	Repositories []ProjectRepository `gorm:"foreignKey:ProjectID" json:"repositories,omitempty"`
	Members      []ProjectMember     `gorm:"foreignKey:ProjectID" json:"members,omitempty"`
}

func (Project) TableName() string { return "projects" }

// ProjectMember grants a project-scoped collaboration role.
type ProjectMember struct {
	Base
	ProjectID string   `gorm:"type:uuid;uniqueIndex:idx_project_member;not null" json:"project_id"`
	UserID    string   `gorm:"type:uuid;uniqueIndex:idx_project_member;not null" json:"user_id"`
	Role      string   `gorm:"size:20;default:viewer;index" json:"role"`
	AddedBy   string   `gorm:"type:uuid;index" json:"added_by"`
	Project   *Project `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	User      *User    `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (ProjectMember) TableName() string { return "project_members" }

// ProjectRepository stores additional source repositories attached to a project.
type ProjectRepository struct {
	Base
	ProjectID string `gorm:"type:uuid;index;not null" json:"project_id"`
	Name      string `gorm:"size:200;not null" json:"name"`
	RepoType  string `gorm:"size:20" json:"repo_type"`
	RepoURL   string `gorm:"size:500" json:"repo_url"`
	Branch    string `gorm:"size:100;default:main" json:"branch"`
	IsPrimary bool   `gorm:"default:false" json:"is_primary"`
	IsActive  bool   `gorm:"default:true;index" json:"is_active"`

	Project *Project `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (ProjectRepository) TableName() string { return "project_repositories" }

// BenchmarkCase stores expected findings or review samples for a project.
type BenchmarkCase struct {
	Base
	ProjectID      string `gorm:"type:uuid;index;index:idx_benchmark_project_cluster;not null" json:"project_id"`
	ClusterID      string `gorm:"size:100;index:idx_benchmark_project_cluster" json:"cluster_id"`
	Taxonomy       string `gorm:"size:100;index" json:"taxonomy"`
	EntryAnchor    string `gorm:"size:300" json:"entry_anchor"`
	EffectAnchor   string `gorm:"size:300" json:"effect_anchor"`
	SourceRevision string `gorm:"size:100;index" json:"source_revision"`
	Title          string `gorm:"size:300;not null" json:"title"`
	Description    string `gorm:"type:text" json:"description"`
	FilePath       string `gorm:"size:500" json:"file_path"`
	LineNumber     int    `json:"line_number"`
	Severity       string `gorm:"size:20" json:"severity"`
	Category       string `gorm:"size:100" json:"category"`
	Expected       string `gorm:"type:text" json:"expected"`
	IsActive       bool   `gorm:"default:true;index" json:"is_active"`

	Project *Project `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (BenchmarkCase) TableName() string { return "benchmark_cases" }

// BenchmarkRun stores evaluation metrics for a project scan against benchmark cases.
type BenchmarkRun struct {
	Base
	ProjectID             string  `gorm:"type:uuid;index;not null" json:"project_id"`
	ScanTaskID            string  `gorm:"type:uuid;index" json:"scan_task_id"`
	TotalCases            int     `json:"total_cases"`
	CandidateMatchedCases int     `json:"candidate_matched_cases"`
	ConfirmedMatchedCases int     `json:"confirmed_matched_cases"`
	MatchedCases          int     `json:"matched_cases"`
	MissedCases           int     `json:"missed_cases"`
	ReportableCases       int     `json:"reportable_cases"`
	Recall                float64 `json:"recall"`
	CandidateRecall       float64 `json:"candidate_recall"`
	ConfirmedRecall       float64 `json:"confirmed_recall"`
	ReportRecall          float64 `json:"report_recall"`
	FalsePositives        int     `json:"false_positives"`
	MetricsJSON           string  `gorm:"type:jsonb;default:'{}'" json:"metrics_json"`

	Project  *Project  `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	ScanTask *ScanTask `gorm:"foreignKey:ScanTaskID" json:"scan_task,omitempty"`
}

func (BenchmarkRun) TableName() string { return "benchmark_runs" }

func (b *BenchmarkRun) BeforeCreate(tx *gorm.DB) error {
	if err := b.Base.BeforeCreate(tx); err != nil {
		return err
	}
	b.MetricsJSON = defaultJSONObject(b.MetricsJSON)
	return nil
}

func (b *BenchmarkRun) BeforeSave(tx *gorm.DB) error {
	b.MetricsJSON = defaultJSONObject(b.MetricsJSON)
	return nil
}

// InstantAnalysis stores one-off code review runs that are not tied to a project.
type InstantAnalysis struct {
	Base
	UserID       string `gorm:"type:uuid;index;not null" json:"user_id"`
	Language     string `gorm:"size:50" json:"language"`
	Title        string `gorm:"size:200" json:"title"`
	Code         string `gorm:"type:text" json:"code,omitempty"`
	Status       string `gorm:"size:20;default:completed;index" json:"status"`
	FindingsJSON string `gorm:"type:jsonb;default:'[]'" json:"findings_json"`
	Summary      string `gorm:"type:text" json:"summary"`

	User *User `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (InstantAnalysis) TableName() string { return "instant_analyses" }

func (a *InstantAnalysis) BeforeCreate(tx *gorm.DB) error {
	if err := a.Base.BeforeCreate(tx); err != nil {
		return err
	}
	a.FindingsJSON = defaultJSONArray(a.FindingsJSON)
	return nil
}

func (a *InstantAnalysis) BeforeSave(tx *gorm.DB) error {
	a.FindingsJSON = defaultJSONArray(a.FindingsJSON)
	return nil
}

// SSHCred SSH 凭证
type SSHCred struct {
	Base
	Name        string `gorm:"size:100;not null" json:"name"`
	UserID      string `gorm:"type:uuid;index;not null" json:"user_id"`
	Host        string `gorm:"size:255" json:"host"`
	Username    string `gorm:"size:100" json:"username"`
	PrivateKey  string `gorm:"text" json:"-"` // 加密存储
	Fingerprint string `gorm:"size:255" json:"fingerprint"`

	User *User `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (SSHCred) TableName() string { return "ssh_credentials" }

// GitCredential Git 平台访问凭证（每用户独立，加密存储）
type GitCredential struct {
	Base
	UserID   string `gorm:"type:uuid;index;not null" json:"user_id"`
	Platform string `gorm:"size:20;not null" json:"platform"` // github, gitlab, gitea
	// TokenEncrypted 加密后的 API Token / Personal Access Token
	TokenEncrypted string `gorm:"type:text;not null" json:"-"`
	// TokenMasked 脱敏显示（仅前4位 + ****）
	TokenMasked string `gorm:"size:30" json:"token_masked"`
	// BaseURL 自托管平台的地址（GitHub/GitLab 官方可留空）
	BaseURL string `gorm:"size:500" json:"base_url"`
	// Username 关联的用户名（可选，用于显示）
	Username string `gorm:"size:100" json:"username"`

	User *User `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (GitCredential) TableName() string { return "git_credentials" }

// LLMConfig LLM 配置（支持全局/部门/个人三级作用域）
type LLMConfig struct {
	Base
	// Scope 作用域：global=全局（仅超管），department=部门（部门管理员），personal=个人
	Scope string `gorm:"size:20;not null;index" json:"scope"`
	// TargetID 目标 ID：global 时为空，department 时为部门 ID，personal 时为用户 ID
	TargetID *string `gorm:"type:uuid;index" json:"target_id"`
	// CreatorID 创建者用户 ID
	CreatorID string `gorm:"type:uuid;index;not null" json:"creator_id"`

	// LLM 配置
	Provider               string  `gorm:"size:50" json:"provider"`
	Model                  string  `gorm:"size:100" json:"model"`
	BaseURL                string  `gorm:"size:500" json:"base_url"`
	APIKeyEncrypted        string  `gorm:"type:text" json:"-"` // 加密存储
	APIKeyMasked           string  `gorm:"size:120" json:"api_key_masked"`
	Concurrent             int     `json:"concurrent"`
	Timeout                int     `json:"timeout"`
	Stream                 bool    `json:"stream" gorm:"not null;default:false"`
	Temperature            float64 `json:"temperature"`
	MaxTokens              int     `json:"max_tokens"`
	ContextWindow          int     `json:"context_window"`
	TopP                   float64 `json:"top_p"`
	FrequencyPenalty       float64 `json:"frequency_penalty"`
	PresencePenalty        float64 `json:"presence_penalty"`
	ScannerModel           string  `gorm:"size:100" json:"scanner_model"`
	AnalyzerModel          string  `gorm:"size:100" json:"analyzer_model"`
	ConfirmerModel         string  `gorm:"size:100" json:"confirmer_model"`
	AgentPerTaskConcurrent int     `json:"agent_per_task_concurrent"`
	AgentPerTaskBurst      int     `json:"agent_per_task_burst"`
	AgentRequestsPerSecond float64 `json:"agent_requests_per_second"`
	ScannerBatchMax        int     `json:"scanner_batch_max"`

	// 高危复核：Critical/High 确认后的对抗反驳与第二模型独立盲审
	AdversarialReviewDisabled bool   `gorm:"not null;default:false" json:"adversarial_review_disabled"`
	SecondOpinionProvider     string `gorm:"size:50" json:"second_opinion_provider"`
	SecondOpinionModel        string `gorm:"size:100" json:"second_opinion_model"`
	SecondOpinionBaseURL      string `gorm:"size:500" json:"second_opinion_base_url"`
	SecondOpinionAPIKeyEnc    string `gorm:"type:text" json:"-"`
	SecondOpinionAPIKeyMasked string `gorm:"size:120" json:"second_opinion_api_key_masked"`

	// Embedding 配置
	EmbeddingModel        string `gorm:"size:100" json:"embedding_model"`
	EmbeddingBaseURL      string `gorm:"size:500" json:"embedding_base_url"`
	EmbeddingAPIKeyEnc    string `gorm:"type:text" json:"-"` // 加密存储
	EmbeddingAPIKeyMasked string `gorm:"size:120" json:"embedding_api_key_masked"`
	EmbeddingDimensions   int    `json:"embedding_dimensions"`
	EmbeddingConcurrent   int    `json:"embedding_concurrent"`

	// RAG 配置
	RAGChunkSize    int `json:"rag_chunk_size"`
	RAGChunkOverlap int `json:"rag_chunk_overlap"`
	RAGTopK         int `json:"rag_top_k"`

	Creator *User `gorm:"foreignKey:CreatorID" json:"creator,omitempty"`
}

func (LLMConfig) TableName() string { return "llm_configs" }

// ScanTask 扫描任务
type ScanTask struct {
	InterruptedRecoveries int        `gorm:"not null;default:0" json:"interrupted_recoveries"`
	PausedExecutions      int        `gorm:"not null;default:0" json:"paused_executions"`
	Attempts              int        `gorm:"default:0" json:"attempts"`
	MaxAttempts           int        `gorm:"default:2" json:"max_attempts"`
	QueuedAt              *time.Time `gorm:"index" json:"queued_at"`
	Base
	ProjectID            string     `gorm:"type:uuid;index;not null" json:"project_id"`
	UserID               string     `gorm:"type:uuid;index;not null" json:"user_id"`
	Status               string     `gorm:"size:40;default:pending;index" json:"status"` // pending, running, paused, completed, completed_with_warnings, failed, cancelled
	ScanType             string     `gorm:"size:20;default:full" json:"scan_type"`       // full, quick, agent, incremental
	Priority             int        `gorm:"default:0" json:"priority"`
	TotalFiles           int        `json:"total_files"`
	ScannedFiles         int        `json:"scanned_files"`
	Findings             int        `json:"findings"`
	Critical             int        `json:"critical"`
	High                 int        `json:"high"`
	Medium               int        `json:"medium"`
	Low                  int        `json:"low"`
	Info                 int        `json:"info"`
	StartedAt            *time.Time `json:"started_at"`
	CompletedAt          *time.Time `json:"completed_at"`
	ErrorMsg             string     `gorm:"text" json:"error_msg"`
	Config               string     `gorm:"type:jsonb;default:'{}'" json:"config"` // 扫描配置 JSON
	Phase                string     `gorm:"size:40;index" json:"phase"`
	QualityScore         float64    `json:"quality_score"`
	RiskScore            float64    `json:"risk_score"`
	QualityMetricsJSON   string     `gorm:"type:jsonb;default:'{}'" json:"quality_metrics_json"`
	BenchmarkMetricsJSON string     `gorm:"type:jsonb;default:'{}'" json:"benchmark_metrics_json"`
	SnapshotJSON         string     `gorm:"type:jsonb;default:'{}'" json:"snapshot_json"`
	// TriggerSource records where the scan was started: web, cicd or api.
	TriggerSource string `gorm:"size:20;default:web;index" json:"trigger_source"`
	// Branch and CommitSHA identify the scanned source for cross-scan finding
	// tracking; Branch is fixed at queue time, CommitSHA once it is known.
	Branch    string `gorm:"size:200;index" json:"branch"`
	CommitSHA string `gorm:"size:80" json:"commit"`
	// TracksSyncedAt marks that this finished scan's findings were matched to
	// their stable identities; EventsEmittedAt that its end-of-scan callback
	// event was created.
	TracksSyncedAt   *time.Time        `gorm:"index" json:"-"`
	EventsEmittedAt  *time.Time        `gorm:"index" json:"-"`
	Project          *Project          `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	User             *User             `gorm:"foreignKey:UserID" json:"user,omitempty"`
	Findings2        []Finding         `gorm:"foreignKey:ScanTaskID" json:"findings_list,omitempty"`
	AgentEvents      []AgentEvent      `gorm:"foreignKey:TaskID" json:"agent_events,omitempty"`
	AgentCheckpoints []AgentCheckpoint `gorm:"foreignKey:TaskID" json:"agent_checkpoints,omitempty"`
	LLMUsage         *LLMUsageSummary  `gorm:"-" json:"llm_usage,omitempty"`
}

func (ScanTask) TableName() string { return "scan_tasks" }

func (s *ScanTask) BeforeCreate(tx *gorm.DB) error {
	if s.MaxAttempts <= 0 {
		s.MaxAttempts = 2
	}
	if s.QueuedAt == nil {
		now := time.Now()
		s.QueuedAt = &now
	}
	if err := s.Base.BeforeCreate(tx); err != nil {
		return err
	}
	s.Config = defaultJSONObject(s.Config)
	s.QualityMetricsJSON = defaultJSONObject(s.QualityMetricsJSON)
	s.BenchmarkMetricsJSON = defaultJSONObject(s.BenchmarkMetricsJSON)
	s.SnapshotJSON = defaultJSONObject(s.SnapshotJSON)
	return nil
}

func (s *ScanTask) BeforeSave(tx *gorm.DB) error {
	s.Config = defaultJSONObject(s.Config)
	s.QualityMetricsJSON = defaultJSONObject(s.QualityMetricsJSON)
	s.BenchmarkMetricsJSON = defaultJSONObject(s.BenchmarkMetricsJSON)
	s.SnapshotJSON = defaultJSONObject(s.SnapshotJSON)
	return nil
}

// Notification stores a durable, user-scoped message generated by a system
// event. SourceType + SourceID makes event delivery idempotent when a worker
// completion callback is retried.
type Notification struct {
	Base
	UserID     string     `gorm:"type:uuid;not null;index;uniqueIndex:idx_notification_source" json:"user_id"`
	Type       string     `gorm:"size:40;not null;index" json:"type"`
	Title      string     `gorm:"size:200;not null" json:"title"`
	Message    string     `gorm:"type:text" json:"message"`
	Link       string     `gorm:"size:500" json:"link"`
	SourceType string     `gorm:"size:40;not null;uniqueIndex:idx_notification_source" json:"source_type"`
	SourceID   string     `gorm:"size:80;not null;uniqueIndex:idx_notification_source" json:"source_id"`
	ReadAt     *time.Time `gorm:"index" json:"read_at"`
}

func (Notification) TableName() string { return "notifications" }

func (n *Notification) BeforeCreate(tx *gorm.DB) error {
	if err := n.Base.BeforeCreate(tx); err != nil {
		return err
	}
	n.UserID = validUTF8Text(n.UserID)
	n.Type = validUTF8Text(n.Type)
	n.Title = validUTF8Text(n.Title)
	n.Message = validUTF8Text(n.Message)
	n.Link = validUTF8Text(n.Link)
	n.SourceType = validUTF8Text(n.SourceType)
	n.SourceID = validUTF8Text(n.SourceID)
	return nil
}

// AgentEvent records durable lifecycle and tool events for agent scans.
type AgentEvent struct {
	Base
	TaskID       string `gorm:"type:uuid;index;not null" json:"task_id"`
	Sequence     int64  `gorm:"index" json:"sequence"`
	EventType    string `gorm:"size:60;index" json:"event_type"`
	AgentID      string `gorm:"size:120;index" json:"agent_id"`
	AgentName    string `gorm:"size:160" json:"agent_name"`
	Phase        string `gorm:"size:40;index" json:"phase"`
	ToolName     string `gorm:"size:120" json:"tool_name"`
	Status       string `gorm:"size:40;index" json:"status"`
	Message      string `gorm:"type:text" json:"message"`
	MetadataJSON string `gorm:"type:jsonb;default:'{}'" json:"metadata_json"`

	Task *ScanTask `gorm:"foreignKey:TaskID" json:"task,omitempty"`
}

func (AgentEvent) TableName() string { return "agent_events" }

func (e *AgentEvent) BeforeCreate(tx *gorm.DB) error {
	if err := e.Base.BeforeCreate(tx); err != nil {
		return err
	}
	e.normalizeText()
	return nil
}

func (e *AgentEvent) BeforeSave(tx *gorm.DB) error {
	e.normalizeText()
	return nil
}

func (e *AgentEvent) normalizeText() {
	e.TaskID = validUTF8Text(e.TaskID)
	e.EventType = validUTF8Text(e.EventType)
	e.AgentID = validUTF8Text(e.AgentID)
	e.AgentName = validUTF8Text(e.AgentName)
	e.Phase = validUTF8Text(e.Phase)
	e.ToolName = validUTF8Text(e.ToolName)
	e.Status = validUTF8Text(e.Status)
	e.Message = validUTF8Text(e.Message)
	e.MetadataJSON = defaultJSONObject(e.MetadataJSON)
}

// AgentCheckpoint stores resumable and inspectable snapshots for agent scans.
type AgentCheckpoint struct {
	Base
	TaskID    string `gorm:"type:uuid;index;not null" json:"task_id"`
	AgentID   string `gorm:"size:120;index" json:"agent_id"`
	AgentName string `gorm:"size:160" json:"agent_name"`
	Phase     string `gorm:"size:40;index" json:"phase"`
	Iteration int    `json:"iteration"`
	StateJSON string `gorm:"type:jsonb;default:'{}'" json:"state_json"`

	Task *ScanTask `gorm:"foreignKey:TaskID" json:"task,omitempty"`
}

func (AgentCheckpoint) TableName() string { return "agent_checkpoints" }

func (c *AgentCheckpoint) BeforeCreate(tx *gorm.DB) error {
	if err := c.Base.BeforeCreate(tx); err != nil {
		return err
	}
	c.normalizeText()
	return nil
}

func (c *AgentCheckpoint) BeforeSave(tx *gorm.DB) error {
	c.normalizeText()
	return nil
}

func (c *AgentCheckpoint) normalizeText() {
	c.TaskID = validUTF8Text(c.TaskID)
	c.AgentID = validUTF8Text(c.AgentID)
	c.AgentName = validUTF8Text(c.AgentName)
	c.Phase = validUTF8Text(c.Phase)
	c.StateJSON = defaultJSONObject(c.StateJSON)
}

// Finding 审计发现
type Finding struct {
	Base
	ScanTaskID           string     `gorm:"type:uuid;index;not null" json:"scan_task_id"`
	ProjectID            string     `gorm:"type:uuid;index;not null" json:"project_id"`
	FilePath             string     `gorm:"size:500;not null" json:"file_path"`
	LineNumber           int        `json:"line_number"`
	EndLine              int        `json:"end_line"`
	ColumnStart          int        `json:"column_start"`
	ColumnEnd            int        `json:"column_end"`
	Severity             string     `gorm:"size:20;index" json:"severity"`                   // critical, high, medium, low, info
	Dimension            string     `gorm:"size:30;default:security;index" json:"dimension"` // security, bug, performance, style, maintainability
	Category             string     `gorm:"size:100;index" json:"category"`                  // SQL注入, XSS, 等
	Title                string     `gorm:"size:500" json:"title"`
	VulnerabilityType    string     `gorm:"size:200;index" json:"vulnerability_type"`
	Scanner              string     `gorm:"size:100;index" json:"scanner"`
	Description          string     `gorm:"text" json:"description"`
	FunctionName         string     `gorm:"size:255;index" json:"function_name"`
	ClassName            string     `gorm:"size:255;index" json:"class_name"`
	DataFlow             string     `gorm:"text" json:"data_flow"`
	Source               string     `gorm:"text" json:"source"`
	Sink                 string     `gorm:"text" json:"sink"`
	DataFlowPath         string     `gorm:"type:jsonb;default:'[]'" json:"dataflow_path"`
	SourceVariable       string     `gorm:"size:255" json:"source_variable"`
	CodeSnippet          string     `gorm:"text" json:"code_snippet"`
	CodeContext          string     `gorm:"text" json:"code_context"`
	FunctionCode         string     `gorm:"text" json:"function_code"`
	FunctionStartLine    int        `json:"function_start_line"`
	FunctionEndLine      int        `json:"function_end_line"`
	FunctionSourceStatus string     `gorm:"size:40" json:"function_source_status"`
	FunctionSourceReason string     `gorm:"text" json:"function_source_reason"`
	Suggestion           string     `gorm:"text" json:"suggestion"`
	FixCode              string     `gorm:"text" json:"fix_code"`
	FixDescription       string     `gorm:"text" json:"fix_description"`
	POC                  string     `gorm:"text" json:"poc"`
	HasPOC               bool       `gorm:"default:false;index" json:"has_poc"`
	POCCode              string     `gorm:"text" json:"poc_code"`
	POCDescription       string     `gorm:"text" json:"poc_description"`
	POCSteps             string     `gorm:"type:jsonb;default:'[]'" json:"poc_steps"`
	CWE                  string     `gorm:"size:200" json:"cwe"`
	CVE                  string     `gorm:"size:100" json:"cve"`
	Status               string     `gorm:"size:20;default:open;index" json:"status"` // open, confirmed, fixed, false_positive, ignored
	Confidence           float64    `json:"confidence"`                               // 0-1
	IsVerified           bool       `gorm:"default:false;index" json:"is_verified"`
	VerificationStatus   string     `gorm:"size:30;index" json:"verification_status"` // unverified, confirmed, rejected, needs_review, not_required
	VerificationReason   string     `gorm:"type:text" json:"verification_reason"`
	VerificationMethod   string     `gorm:"type:text" json:"verification_method"`
	VerificationResult   string     `gorm:"type:jsonb;default:'{}'" json:"verification_result"`
	VerifiedAt           *time.Time `json:"verified_at"`
	AIExplanation        string     `gorm:"type:text" json:"ai_explanation"`
	XAIWhat              string     `gorm:"type:text" json:"xai_what"`
	XAIWhy               string     `gorm:"type:text" json:"xai_why"`
	XAIHow               string     `gorm:"type:text" json:"xai_how"`
	XAIImpact            string     `gorm:"type:text" json:"xai_impact"`
	MatchedRuleCode      string     `gorm:"size:200;index" json:"matched_rule_code"`
	MatchedPattern       string     `gorm:"type:text" json:"matched_pattern"`
	CVSSScore            float64    `json:"cvss_score"`
	CVSSVector           string     `gorm:"size:500" json:"cvss_vector"`
	References           string     `gorm:"type:jsonb;default:'[]'" json:"references"`
	Tags                 string     `gorm:"type:jsonb;default:'[]'" json:"tags"`
	FindingMetadata      string     `gorm:"type:jsonb;default:'{}'" json:"finding_metadata"`
	Fingerprint          string     `gorm:"size:64;index" json:"fingerprint"`
	ChainNodes           string     `gorm:"type:jsonb;default:'[]'" json:"chain_nodes"`
	EvidenceJSON         string     `gorm:"type:jsonb;default:'{}'" json:"evidence_json"`
	EvidenceGrade        string     `gorm:"size:10;index" json:"evidence_grade"`
	MissingEvidence      string     `gorm:"type:jsonb;default:'[]'" json:"missing_evidence"`
	// ConfidenceTier separates deterministic proof from model-only agreement:
	// confirmed, likely, needs_review, rejected, informational.
	ConfidenceTier string `gorm:"size:20;index" json:"confidence_tier"`
	// TrackID is the stable finding_id shared by the observations of one issue
	// across scans of the same project branch (see FindingTrack).
	TrackID string `gorm:"size:40;index" json:"stable_id,omitempty"`

	ScanTask *ScanTask `gorm:"foreignKey:ScanTaskID" json:"scan_task,omitempty"`
}

func (Finding) TableName() string { return "findings" }

func (f *Finding) BeforeCreate(tx *gorm.DB) error {
	if err := f.Base.BeforeCreate(tx); err != nil {
		return err
	}
	f.normalizeText()
	return nil
}

func (f *Finding) BeforeSave(tx *gorm.DB) error {
	f.normalizeText()
	return nil
}

func (f *Finding) normalizeText() {
	f.FilePath = validUTF8Text(f.FilePath)
	f.Severity = validUTF8Text(f.Severity)
	f.Dimension = validUTF8Text(f.Dimension)
	f.Category = validUTF8Text(f.Category)
	f.VulnerabilityType = validUTF8Text(f.VulnerabilityType)
	f.Title = validUTF8Text(f.Title)
	f.Scanner = validUTF8Text(f.Scanner)
	f.Description = validUTF8Text(f.Description)
	f.FunctionName = validUTF8Text(f.FunctionName)
	f.ClassName = validUTF8Text(f.ClassName)
	f.DataFlow = validUTF8Text(f.DataFlow)
	f.Source = validUTF8Text(f.Source)
	f.Sink = validUTF8Text(f.Sink)
	f.SourceVariable = validUTF8Text(f.SourceVariable)
	f.CodeSnippet = validUTF8Text(f.CodeSnippet)
	f.CodeContext = validUTF8Text(f.CodeContext)
	f.FunctionCode = validUTF8Text(f.FunctionCode)
	f.Suggestion = validUTF8Text(f.Suggestion)
	f.FixCode = validUTF8Text(f.FixCode)
	f.FixDescription = validUTF8Text(f.FixDescription)
	f.POC = validUTF8Text(f.POC)
	f.POCCode = validUTF8Text(f.POCCode)
	f.POCDescription = validUTF8Text(f.POCDescription)
	f.CWE = validUTF8Text(f.CWE)
	f.CVE = validUTF8Text(f.CVE)
	f.Status = validUTF8Text(f.Status)
	f.VerificationStatus = validUTF8Text(f.VerificationStatus)
	f.VerificationReason = validUTF8Text(f.VerificationReason)
	f.VerificationMethod = validUTF8Text(f.VerificationMethod)
	f.AIExplanation = validUTF8Text(f.AIExplanation)
	f.XAIWhat = validUTF8Text(f.XAIWhat)
	f.XAIWhy = validUTF8Text(f.XAIWhy)
	f.XAIHow = validUTF8Text(f.XAIHow)
	f.XAIImpact = validUTF8Text(f.XAIImpact)
	f.MatchedRuleCode = validUTF8Text(f.MatchedRuleCode)
	f.MatchedPattern = validUTF8Text(f.MatchedPattern)
	f.CVSSVector = limitedUTF8Text(f.CVSSVector, 500)
	f.Fingerprint = validUTF8Text(f.Fingerprint)
	f.EvidenceGrade = validUTF8Text(f.EvidenceGrade)
	f.DataFlowPath = defaultJSONArray(f.DataFlowPath)
	f.POCSteps = defaultJSONArray(f.POCSteps)
	f.References = defaultJSONArray(f.References)
	f.Tags = defaultJSONArray(f.Tags)
	f.VerificationResult = defaultJSONObject(f.VerificationResult)
	f.FindingMetadata = defaultJSONObject(f.FindingMetadata)
	f.ChainNodes = defaultJSONArray(f.ChainNodes)
	f.EvidenceJSON = defaultJSONObject(f.EvidenceJSON)
	f.MissingEvidence = defaultJSONArray(f.MissingEvidence)
}

// FindingChainNode stores one normalized step in a finding's source-to-sink chain.
type FindingChainNode struct {
	Base
	FindingID            string `gorm:"type:uuid;index;not null" json:"finding_id"`
	ScanTaskID           string `gorm:"type:uuid;index;not null" json:"scan_task_id"`
	ProjectID            string `gorm:"type:uuid;index;not null" json:"project_id"`
	NodeKey              string `gorm:"size:700;index" json:"node_key"`
	Role                 string `gorm:"size:60;index" json:"role"`
	Name                 string `gorm:"size:300" json:"name"`
	FilePath             string `gorm:"size:500;index" json:"file_path"`
	LineNumber           int    `json:"line_number"`
	Evidence             string `gorm:"type:text" json:"evidence"`
	OrderIndex           int    `gorm:"index" json:"order_index"`
	Source               string `gorm:"size:80;index" json:"source"`
	FunctionCode         string `gorm:"type:text" json:"function_code"`
	FunctionStartLine    int    `json:"function_start_line"`
	FunctionEndLine      int    `json:"function_end_line"`
	FunctionName         string `gorm:"type:text" json:"function_name"`
	FunctionSourceStatus string `gorm:"size:40" json:"function_source_status"`
	FunctionSourceReason string `gorm:"type:text" json:"function_source_reason"`

	Finding  *Finding  `gorm:"foreignKey:FindingID" json:"finding,omitempty"`
	ScanTask *ScanTask `gorm:"foreignKey:ScanTaskID" json:"scan_task,omitempty"`
	Project  *Project  `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (FindingChainNode) TableName() string { return "finding_chain_nodes" }

func (n *FindingChainNode) BeforeCreate(tx *gorm.DB) error {
	if err := n.Base.BeforeCreate(tx); err != nil {
		return err
	}
	n.normalizeText()
	return nil
}

func (n *FindingChainNode) BeforeSave(tx *gorm.DB) error {
	n.normalizeText()
	return nil
}

func (n *FindingChainNode) normalizeText() {
	n.FindingID = validUTF8Text(n.FindingID)
	n.ScanTaskID = validUTF8Text(n.ScanTaskID)
	n.ProjectID = validUTF8Text(n.ProjectID)
	n.NodeKey = validUTF8Text(n.NodeKey)
	n.Role = validUTF8Text(n.Role)
	n.Name = validUTF8Text(n.Name)
	n.FilePath = validUTF8Text(n.FilePath)
	n.Evidence = validUTF8Text(n.Evidence)
	n.Source = validUTF8Text(n.Source)
	n.FunctionCode = validUTF8Text(n.FunctionCode)
	n.FunctionName = validUTF8Text(n.FunctionName)
	n.FunctionSourceStatus = validUTF8Text(n.FunctionSourceStatus)
	n.FunctionSourceReason = validUTF8Text(n.FunctionSourceReason)
}

// FindingChainEdge stores a lightweight directed edge between adjacent chain nodes.
type FindingChainEdge struct {
	Base
	FindingID    string `gorm:"type:uuid;index;not null" json:"finding_id"`
	ScanTaskID   string `gorm:"type:uuid;index;not null" json:"scan_task_id"`
	ProjectID    string `gorm:"type:uuid;index;not null" json:"project_id"`
	SourceNodeID string `gorm:"type:uuid;index;not null" json:"source_node_id"`
	TargetNodeID string `gorm:"type:uuid;index;not null" json:"target_node_id"`
	EdgeType     string `gorm:"size:80;index" json:"edge_type"`
	Evidence     string `gorm:"type:text" json:"evidence"`
	OrderIndex   int    `gorm:"index" json:"order_index"`

	Finding    *Finding          `gorm:"foreignKey:FindingID" json:"finding,omitempty"`
	ScanTask   *ScanTask         `gorm:"foreignKey:ScanTaskID" json:"scan_task,omitempty"`
	Project    *Project          `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	SourceNode *FindingChainNode `gorm:"foreignKey:SourceNodeID" json:"source_node,omitempty"`
	TargetNode *FindingChainNode `gorm:"foreignKey:TargetNodeID" json:"target_node,omitempty"`
}

func (FindingChainEdge) TableName() string { return "finding_chain_edges" }

func (e *FindingChainEdge) BeforeCreate(tx *gorm.DB) error {
	if err := e.Base.BeforeCreate(tx); err != nil {
		return err
	}
	e.normalizeText()
	return nil
}

func (e *FindingChainEdge) BeforeSave(tx *gorm.DB) error {
	e.normalizeText()
	return nil
}

func (e *FindingChainEdge) normalizeText() {
	e.FindingID = validUTF8Text(e.FindingID)
	e.ScanTaskID = validUTF8Text(e.ScanTaskID)
	e.ProjectID = validUTF8Text(e.ProjectID)
	e.SourceNodeID = validUTF8Text(e.SourceNodeID)
	e.TargetNodeID = validUTF8Text(e.TargetNodeID)
	e.EdgeType = validUTF8Text(e.EdgeType)
	e.Evidence = validUTF8Text(e.Evidence)
}

// FindingReviewKnowledge stores analyst review decisions that should influence future scans.
type FindingReviewKnowledge struct {
	Base
	ProjectID  string `gorm:"type:uuid;index;index:idx_review_exact_verdict,priority:1;not null" json:"project_id"`
	FindingID  string `gorm:"type:uuid;index" json:"finding_id"`
	ScanTaskID string `gorm:"type:uuid;index" json:"scan_task_id"`
	UserID     string `gorm:"type:uuid;index" json:"user_id"`
	Verdict    string `gorm:"size:30;index;not null" json:"verdict"`
	Signature  string `gorm:"size:700;index;not null" json:"signature"`
	Title      string `gorm:"size:500" json:"title"`
	Category   string `gorm:"size:100;index" json:"category"`
	Scanner    string `gorm:"size:100;index" json:"scanner"`
	FilePath   string `gorm:"size:500;index" json:"file_path"`
	LineNumber int    `json:"line_number"`
	// Keep this aligned with findings.cwe. A finding can legitimately carry a
	// compact list of CWEs (for example "CWE-20, CWE-417, CWE-502"), and AuditInfo
	// persists that value verbatim as reusable review knowledge.
	CWE        string  `gorm:"size:200" json:"cwe"`
	Confidence float64 `json:"confidence"`
	Active     bool    `gorm:"default:true;index" json:"active"`
	Scope      string  `gorm:"size:40;default:finding;index" json:"scope"`
	Source     string  `gorm:"size:80;default:manual_review;index" json:"source"`
	// Automated verdicts are reusable only when all three values match. Human
	// review records intentionally do not depend on these fields and continue to
	// take precedence through their broader project signatures.
	SourceFingerprint    string `gorm:"size:64;index:idx_review_exact_verdict,priority:2" json:"source_fingerprint,omitempty"`
	CandidateFingerprint string `gorm:"size:64;index:idx_review_exact_verdict,priority:3" json:"candidate_fingerprint,omitempty"`
	RuleVersion          string `gorm:"size:200;index:idx_review_exact_verdict,priority:4" json:"rule_version,omitempty"`
	Content              string `gorm:"type:text" json:"content"`
	EvidenceJSON         string `gorm:"type:jsonb;default:'{}'" json:"evidence_json"`

	Project  *Project  `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	Finding  *Finding  `gorm:"foreignKey:FindingID" json:"finding,omitempty"`
	ScanTask *ScanTask `gorm:"foreignKey:ScanTaskID" json:"scan_task,omitempty"`
	User     *User     `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (FindingReviewKnowledge) TableName() string { return "finding_review_knowledge" }

func (k *FindingReviewKnowledge) BeforeCreate(tx *gorm.DB) error {
	if err := k.Base.BeforeCreate(tx); err != nil {
		return err
	}
	k.normalizeText()
	return nil
}

func (k *FindingReviewKnowledge) BeforeSave(tx *gorm.DB) error {
	k.normalizeText()
	return nil
}

func (k *FindingReviewKnowledge) normalizeText() {
	k.Verdict = validUTF8Text(k.Verdict)
	k.Signature = validUTF8Text(k.Signature)
	k.Title = validUTF8Text(k.Title)
	k.Category = validUTF8Text(k.Category)
	k.Scanner = validUTF8Text(k.Scanner)
	k.FilePath = validUTF8Text(k.FilePath)
	k.CWE = validUTF8Text(k.CWE)
	k.Scope = validUTF8Text(k.Scope)
	k.Source = validUTF8Text(k.Source)
	k.SourceFingerprint = validUTF8Text(k.SourceFingerprint)
	k.CandidateFingerprint = validUTF8Text(k.CandidateFingerprint)
	k.RuleVersion = validUTF8Text(k.RuleVersion)
	k.Content = validUTF8Text(k.Content)
	k.EvidenceJSON = defaultJSONObject(k.EvidenceJSON)
	if strings.TrimSpace(k.Scope) == "" {
		k.Scope = "finding"
	}
	if strings.TrimSpace(k.Source) == "" {
		k.Source = "manual_review"
	}
}

// ProjectSecurityModel is a project-scoped entry of the security model library
// (source, sink, sanitizer, global defense, auto-escaping context, or a path
// classification). Entries learned from triage stay pending until an analyst
// approves them; only approved entries influence a scan.
type ProjectSecurityModel struct {
	Base
	ProjectID       string     `gorm:"type:uuid;index;not null" json:"project_id"`
	Kind            string     `gorm:"size:20;index;not null" json:"kind"`
	EntryJSON       string     `gorm:"type:jsonb;default:'{}'" json:"entry_json"`
	Status          string     `gorm:"size:20;index;default:pending" json:"status"`
	Origin          string     `gorm:"size:40;index;default:manual" json:"origin"`
	SourceFindingID string     `gorm:"type:uuid;index" json:"source_finding_id"`
	Reason          string     `gorm:"type:text" json:"reason"`
	CreatedBy       string     `gorm:"type:uuid;index" json:"created_by"`
	ReviewedBy      string     `gorm:"type:uuid;index" json:"reviewed_by"`
	ReviewedAt      *time.Time `json:"reviewed_at"`

	Project *Project `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (ProjectSecurityModel) TableName() string { return "project_security_models" }

func (m *ProjectSecurityModel) BeforeSave(tx *gorm.DB) error {
	m.EntryJSON = normalizePostgresJSON(m.EntryJSON, true)
	return nil
}

// AuditRule 审计规则
// FindingSuppressionRule stores time-bound suppression decisions for recurring findings.
type FindingSuppressionRule struct {
	Base
	ProjectID       string     `gorm:"type:uuid;index;not null" json:"project_id"`
	SourceFindingID string     `gorm:"type:uuid;index" json:"source_finding_id"`
	OwnerID         string     `gorm:"type:uuid;index" json:"owner_id"`
	Signature       string     `gorm:"size:700;index;not null" json:"signature"`
	ClassKey        string     `gorm:"size:120;index" json:"class_key"`
	FilePath        string     `gorm:"size:500;index" json:"file_path"`
	Reason          string     `gorm:"type:text" json:"reason"`
	Active          bool       `gorm:"default:true;index" json:"active"`
	ExpiresAt       *time.Time `gorm:"index" json:"expires_at"`
	TriggerCount    int        `json:"trigger_count"`
	LastTriggeredAt *time.Time `json:"last_triggered_at"`

	Project       *Project `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
	SourceFinding *Finding `gorm:"foreignKey:SourceFindingID" json:"source_finding,omitempty"`
	Owner         *User    `gorm:"foreignKey:OwnerID" json:"owner,omitempty"`
}

func (FindingSuppressionRule) TableName() string { return "finding_suppression_rules" }

type AuditRule struct {
	Base
	RuleSetID   *string `gorm:"type:uuid;index" json:"rule_set_id"`
	Name        string  `gorm:"size:200;not null" json:"name"`
	Description string  `gorm:"text" json:"description"`
	Category    string  `gorm:"size:100;index" json:"category"`
	Severity    string  `gorm:"size:20" json:"severity"`
	Language    string  `gorm:"size:50;index" json:"language"`
	Pattern     string  `gorm:"text" json:"pattern"`                    // 正则或规则定义
	RuleType    string  `gorm:"size:20;default:regex" json:"rule_type"` // regex, llm, hybrid
	IsBuiltin   bool    `gorm:"default:false" json:"is_builtin"`
	IsActive    bool    `gorm:"default:true;index" json:"is_active"`
	CWE         string  `gorm:"size:50" json:"cwe"`

	RuleSet *AuditRuleSet `gorm:"foreignKey:RuleSetID" json:"rule_set,omitempty"`
}

func (AuditRule) TableName() string { return "audit_rules" }

// AuditRuleSet groups audit rules for import/export and project selection.
type AuditRuleSet struct {
	Base
	Name        string      `gorm:"size:200;not null" json:"name"`
	Description string      `gorm:"type:text" json:"description"`
	Language    string      `gorm:"size:50;index" json:"language"`
	Category    string      `gorm:"size:100;index" json:"category"`
	Version     string      `gorm:"size:60;default:v1" json:"version"`
	Source      string      `gorm:"size:120;index" json:"source"`
	ChangeLog   string      `gorm:"type:text" json:"change_log"`
	IsBuiltin   bool        `gorm:"default:false" json:"is_builtin"`
	IsActive    bool        `gorm:"default:true;index" json:"is_active"`
	Rules       []AuditRule `gorm:"foreignKey:RuleSetID" json:"rules,omitempty"`
}

func (AuditRuleSet) TableName() string { return "audit_rule_sets" }

// AuditRuleSetVersion stores immutable rule package snapshots.
type AuditRuleSetVersion struct {
	Base
	RuleSetID string `gorm:"type:uuid;index;not null" json:"rule_set_id"`
	Version   string `gorm:"size:60;index" json:"version"`
	Source    string `gorm:"size:120;index" json:"source"`
	ChangeLog string `gorm:"type:text" json:"change_log"`
	RulesJSON string `gorm:"type:jsonb;default:'[]'" json:"rules_json"`

	RuleSet *AuditRuleSet `gorm:"foreignKey:RuleSetID" json:"rule_set,omitempty"`
}

func (AuditRuleSetVersion) TableName() string { return "audit_rule_set_versions" }

func (v *AuditRuleSetVersion) BeforeCreate(tx *gorm.DB) error {
	if err := v.Base.BeforeCreate(tx); err != nil {
		return err
	}
	v.RulesJSON = defaultJSONArray(v.RulesJSON)
	return nil
}

func (v *AuditRuleSetVersion) BeforeSave(tx *gorm.DB) error {
	v.RulesJSON = defaultJSONArray(v.RulesJSON)
	return nil
}

// PromptTemplate 提示词模板
type PromptTemplate struct {
	Base
	Name        string `gorm:"size:200;not null" json:"name"`
	Description string `gorm:"text" json:"description"`
	Category    string `gorm:"size:100;index" json:"category"`
	Content     string `gorm:"text;not null" json:"content"`
	Language    string `gorm:"size:50" json:"language"`
	IsBuiltin   bool   `gorm:"default:false" json:"is_builtin"`
	IsActive    bool   `gorm:"default:true" json:"is_active"`
	IsDefault   bool   `gorm:"default:false;index" json:"is_default"`
}

func (PromptTemplate) TableName() string { return "prompt_templates" }

// SystemSetting 系统设置
type SystemSetting struct {
	Key       string    `gorm:"primaryKey;size:100" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	Category  string    `gorm:"size:50;index" json:"category"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (SystemSetting) TableName() string { return "system_settings" }

// OAuthLoginState is a short-lived, single-use CSRF state for OAuth callbacks.
type OAuthLoginState struct {
	State       string    `gorm:"primaryKey;size:120" json:"-"`
	Provider    string    `gorm:"size:30;index;not null" json:"provider"`
	RedirectURI string    `gorm:"size:500;not null" json:"redirect_uri"`
	ExpiresAt   time.Time `gorm:"index;not null" json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

func (OAuthLoginState) TableName() string { return "oauth_login_states" }

// ScanSchedule triggers durable scan tasks from a cron expression.
type ScanSchedule struct {
	Base
	ProjectID  string     `gorm:"type:uuid;index;not null" json:"project_id"`
	CreatorID  string     `gorm:"type:uuid;index;not null" json:"creator_id"`
	Name       string     `gorm:"size:200;not null" json:"name"`
	Cron       string     `gorm:"size:100;not null" json:"cron"`
	ScanType   string     `gorm:"size:20;default:full" json:"scan_type"`
	Config     string     `gorm:"type:jsonb;default:'{}'" json:"config"`
	Priority   int        `json:"priority"`
	Enabled    bool       `gorm:"default:true;index" json:"enabled"`
	NextRunAt  time.Time  `gorm:"index" json:"next_run_at"`
	LastRunAt  *time.Time `json:"last_run_at"`
	LastTaskID *string    `gorm:"type:uuid" json:"last_task_id"`
	Project    *Project   `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (ScanSchedule) TableName() string { return "scan_schedules" }
func (s *ScanSchedule) BeforeCreate(tx *gorm.DB) error {
	if err := s.Base.BeforeCreate(tx); err != nil {
		return err
	}
	s.Config = defaultJSONObject(s.Config)
	return nil
}
func (s *ScanSchedule) BeforeSave(tx *gorm.DB) error {
	s.Config = defaultJSONObject(s.Config)
	return nil
}

// RepositoryWebhook maps signed Git provider events to incremental scans.
type RepositoryWebhook struct {
	Base
	ProjectID       string     `gorm:"type:uuid;index;not null" json:"project_id"`
	CreatorID       string     `gorm:"type:uuid;index;not null" json:"creator_id"`
	Provider        string     `gorm:"size:20;index;not null" json:"provider"`
	SecretEncrypted string     `gorm:"type:text;not null" json:"-"`
	Enabled         bool       `gorm:"default:true;index" json:"enabled"`
	ScanType        string     `gorm:"size:20;default:incremental" json:"scan_type"`
	LastDeliveryID  string     `gorm:"size:200;index" json:"last_delivery_id"`
	LastTriggeredAt *time.Time `json:"last_triggered_at"`
	Project         *Project   `gorm:"foreignKey:ProjectID" json:"project,omitempty"`
}

func (RepositoryWebhook) TableName() string { return "repository_webhooks" }

// FixProposal is an auditable AI/manual patch proposal; applying it is always explicit.
type FixProposal struct {
	Base
	FindingID      string `gorm:"type:uuid;index;not null" json:"finding_id"`
	ProjectID      string `gorm:"type:uuid;index;not null" json:"project_id"`
	CreatedBy      string `gorm:"type:uuid;index;not null" json:"created_by"`
	FilePath       string `gorm:"size:500;not null" json:"file_path"`
	OriginalCode   string `gorm:"type:text" json:"original_code"`
	FixedCode      string `gorm:"type:text;not null" json:"fixed_code"`
	Patch          string `gorm:"type:text" json:"patch"`
	Status         string `gorm:"size:30;default:proposed;index" json:"status"`
	BranchName     string `gorm:"size:255" json:"branch_name"`
	PullRequestURL string `gorm:"size:1000" json:"pull_request_url"`
	// VerificationStatus: verified | still_vulnerable | rejected | inconclusive
	// (fix closure re-check of the patched function before publishing).
	VerificationStatus string   `gorm:"size:30;index" json:"verification_status"`
	VerificationJSON   string   `gorm:"type:jsonb;default:'{}'" json:"verification"`
	Finding            *Finding `gorm:"foreignKey:FindingID" json:"finding,omitempty"`
}

func (FixProposal) TableName() string { return "fix_proposals" }

// AuditLog 审计日志（操作日志）
type AuditLog struct {
	Base
	UserID    string `gorm:"type:uuid;index" json:"user_id"`
	Action    string `gorm:"size:100;index" json:"action"` // login, create_project, start_scan, etc.
	Resource  string `gorm:"size:100" json:"resource"`
	ResID     string `gorm:"type:text;index" json:"resource_id"`
	Detail    string `gorm:"type:jsonb;default:'{}'" json:"detail"`
	IP        string `gorm:"size:50" json:"ip"`
	UserAgent string `gorm:"size:500" json:"user_agent"`

	User *User `gorm:"foreignKey:UserID" json:"user,omitempty"`
}

func (AuditLog) TableName() string { return "audit_logs" }

func (a *AuditLog) BeforeCreate(tx *gorm.DB) error {
	if err := a.Base.BeforeCreate(tx); err != nil {
		return err
	}
	a.Detail = defaultJSONObject(a.Detail)
	return nil
}

func (a *AuditLog) BeforeSave(tx *gorm.DB) error {
	a.Detail = defaultJSONObject(a.Detail)
	return nil
}

// LoginAttemptBucket is shared authentication throttling state, not a user lock.
type LoginAttemptBucket struct {
	Key       string    `gorm:"primaryKey;size:100"`
	Attempts  int       `gorm:"not null"`
	ExpiresAt time.Time `gorm:"not null;index"`
}

// AllModels 返回所有需要自动迁移的模型
func AllModels() []interface{} {
	return []interface{}{
		&User{},
		&LoginAttemptBucket{},
		&Department{},
		&APIToken{},
		&Project{},
		&ProjectRepository{},
		&ProjectMember{},
		&BenchmarkCase{},
		&InstantAnalysis{},
		&SSHCred{},
		&GitCredential{},
		&LLMConfig{},
		&LLMUsageEvent{},
		&ScanTask{},
		&SBOMSnapshot{},
		&SBOMComponent{},
		&VulnerabilityFeedStatus{},
		&SBOMComponentVuln{},
		&ComponentVulnSyncRun{},
		&Notification{},
		&BenchmarkRun{},
		&AgentEvent{},
		&AgentCheckpoint{},
		&Finding{},
		&FindingChainNode{},
		&FindingChainEdge{},
		&FindingReviewKnowledge{},
		&FindingSuppressionRule{},
		&ProjectSecurityModel{},
		&AuditRuleSet{},
		&AuditRuleSetVersion{},
		&AuditRule{},
		&PromptTemplate{},
		&SystemSetting{},
		&OAuthLoginState{},
		&ScanSchedule{},
		&RepositoryWebhook{},
		&FixProposal{},
		&AuditLog{},
		&FindingTrack{},
		&CICDCallback{},
		&CICDCallbackEvent{},
		&CICDCallbackJob{},
		&CICDCallbackDelivery{},
	}
}
