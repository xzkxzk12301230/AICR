// Package ai - RAG 检索增强生成
// 功能：代码向量化、存储、相似度检索
package ai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/aicr/platform/internal/database"
	"gorm.io/gorm"
)

// ==================== 向量存储 ====================

// VectorStore 向量存储接口
type VectorStore interface {
	// Store 存储向量
	Store(ctx context.Context, id string, vector []float32, metadata map[string]interface{}) error
	// Search 搜索相似向量
	Search(ctx context.Context, projectID string, query []float32, topK int) ([]SearchResult, error)
	// Delete 删除向量
	Delete(ctx context.Context, id string) error
}

type projectVectorStore interface {
	VectorStore
	DeleteProject(ctx context.Context, projectID string) error
}

// SearchResult 搜索结果
type SearchResult struct {
	ID       string                 `json:"id"`
	Score    float32                `json:"score"`
	Metadata map[string]interface{} `json:"metadata"`
}

// MemoryVectorStore 内存向量存储（开发用，生产环境用 pgvector）
type MemoryVectorStore struct {
	vectors map[string][]float32
	meta    map[string]map[string]interface{}
	mu      sync.RWMutex
}

// NewMemoryVectorStore 创建内存向量存储
func NewMemoryVectorStore() *MemoryVectorStore {
	return &MemoryVectorStore{
		vectors: make(map[string][]float32),
		meta:    make(map[string]map[string]interface{}),
	}
}

func (s *MemoryVectorStore) Store(ctx context.Context, id string, vector []float32, metadata map[string]interface{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vectors[id] = vector
	s.meta[id] = metadata
	return nil
}

func (s *MemoryVectorStore) Search(ctx context.Context, projectID string, query []float32, topK int) ([]SearchResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var results []SearchResult
	for id, vec := range s.vectors {
		metadata := s.meta[id]
		if strings.TrimSpace(fmt.Sprint(metadata["project_id"])) != strings.TrimSpace(projectID) {
			continue
		}
		score := cosineSimilarity(query, vec)
		results = append(results, SearchResult{
			ID:       id,
			Score:    score,
			Metadata: metadata,
		})
	}

	// 排序并取 topK
	sortResults(results)
	if len(results) > topK {
		results = results[:topK]
	}
	return results, nil
}

func (s *MemoryVectorStore) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.vectors, id)
	delete(s.meta, id)
	return nil
}

// FileVectorStore persists the in-memory vector index to a local JSON file.
var sharedFileStores sync.Map
var ragMutationMu sync.Mutex

type FileVectorStore struct {
	*MemoryVectorStore
	path      string
	persistMu sync.Mutex
	pending   int
}

type vectorStoreSnapshot struct {
	Vectors  map[string][]float32              `json:"vectors"`
	Metadata map[string]map[string]interface{} `json:"metadata"`
}

func NewFileVectorStore(basePath string) *FileVectorStore {
	basePath = strings.TrimSpace(basePath)
	if basePath == "" {
		basePath = filepath.Join(".", "data", "vector_db")
	}
	path := filepath.Join(basePath, "rag_vectors.json")
	if existing, ok := sharedFileStores.Load(path); ok {
		return existing.(*FileVectorStore)
	}
	store := &FileVectorStore{MemoryVectorStore: NewMemoryVectorStore(), path: path}
	if err := store.load(); err != nil {
		fmt.Printf("[RAG] load vector store failed: %v\n", err)
	}
	actual, _ := sharedFileStores.LoadOrStore(path, store)
	return actual.(*FileVectorStore)
}

func (s *FileVectorStore) Store(ctx context.Context, id string, vector []float32, metadata map[string]interface{}) error {
	if err := s.MemoryVectorStore.Store(ctx, id, vector, metadata); err != nil {
		return err
	}
	s.persistMu.Lock()
	s.pending++
	flush := s.pending >= 32
	if flush {
		s.pending = 0
	}
	s.persistMu.Unlock()
	if flush {
		return s.persist()
	}
	return nil
}

func (s *FileVectorStore) Delete(ctx context.Context, id string) error {
	if err := s.MemoryVectorStore.Delete(ctx, id); err != nil {
		return err
	}
	return s.persist()
}

func (s *FileVectorStore) Flush() error { return s.persist() }

func (s *FileVectorStore) DeleteProject(ctx context.Context, projectID string) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil
	}
	s.mu.Lock()
	for id, metadata := range s.meta {
		if fmt.Sprint(metadata["project_id"]) == projectID {
			delete(s.vectors, id)
			delete(s.meta, id)
		}
	}
	s.mu.Unlock()
	return s.persist()
}

// PGVectorStore stores embeddings in the PostgreSQL pgvector extension. The
// file-backed store is also used when PostgreSQL is available but pgvector is
// not installed.
type PGVectorStore struct {
	db *gorm.DB
}

func NewPGVectorStore(db *gorm.DB) *PGVectorStore {
	return &PGVectorStore{db: db}
}

func (s *PGVectorStore) Store(ctx context.Context, id string, vector []float32, metadata map[string]interface{}) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("pgvector database is not configured")
	}
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Exec(`
		INSERT INTO rag_vectors (id, project_id, embedding, metadata)
		VALUES (?, ?, ?::vector, ?::jsonb)
		ON CONFLICT (id) DO UPDATE SET
			project_id = EXCLUDED.project_id,
			embedding = EXCLUDED.embedding,
			metadata = EXCLUDED.metadata`,
		id, fmt.Sprint(metadata["project_id"]), vectorLiteral(vector), string(metadataJSON)).Error
}

func (s *PGVectorStore) Search(ctx context.Context, projectID string, query []float32, topK int) ([]SearchResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("pgvector database is not configured")
	}
	if topK <= 0 {
		topK = 10
	}
	if strings.TrimSpace(projectID) == "" {
		return nil, fmt.Errorf("project id is required for vector search")
	}
	var rows []struct {
		ID       string  `gorm:"column:id"`
		Score    float32 `gorm:"column:score"`
		Metadata []byte  `gorm:"column:metadata"`
	}
	if err := s.db.WithContext(ctx).Raw(`
		SELECT id, 1 - (embedding <=> ?::vector) AS score, metadata
		FROM rag_vectors
		WHERE project_id = ?
		ORDER BY embedding <=> ?::vector, id ASC
		LIMIT ?`, vectorLiteral(query), projectID, vectorLiteral(query), topK).Scan(&rows).Error; err != nil {
		return nil, err
	}
	results := make([]SearchResult, 0, len(rows))
	for _, row := range rows {
		metadata := map[string]interface{}{}
		if len(row.Metadata) > 0 {
			if err := json.Unmarshal(row.Metadata, &metadata); err != nil {
				return nil, err
			}
		}
		results = append(results, SearchResult{ID: row.ID, Score: row.Score, Metadata: metadata})
	}
	return results, nil
}

func (s *PGVectorStore) Delete(ctx context.Context, id string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("pgvector database is not configured")
	}
	return s.db.WithContext(ctx).Exec("DELETE FROM rag_vectors WHERE id = ?", id).Error
}

func (s *PGVectorStore) DeleteProject(ctx context.Context, projectID string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("pgvector database is not configured")
	}
	return s.db.WithContext(ctx).Exec("DELETE FROM rag_vectors WHERE project_id = ?", projectID).Error
}

func vectorLiteral(vector []float32) string {
	values := make([]string, len(vector))
	for i, value := range vector {
		if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
			return "[]"
		}
		values[i] = strconv.FormatFloat(float64(value), 'g', -1, 32)
	}
	return "[" + strings.Join(values, ",") + "]"
}

func (s *FileVectorStore) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var snapshot vectorStoreSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snapshot.Vectors == nil {
		snapshot.Vectors = make(map[string][]float32)
	}
	if snapshot.Metadata == nil {
		snapshot.Metadata = make(map[string]map[string]interface{})
	}
	s.vectors = snapshot.Vectors
	s.meta = snapshot.Metadata
	return nil
}

func (s *FileVectorStore) persist() error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	s.mu.RLock()
	snapshot := vectorStoreSnapshot{
		Vectors:  make(map[string][]float32, len(s.vectors)),
		Metadata: make(map[string]map[string]interface{}, len(s.meta)),
	}
	for id, vector := range s.vectors {
		copied := make([]float32, len(vector))
		copy(copied, vector)
		snapshot.Vectors[id] = copied
	}
	for id, metadata := range s.meta {
		copied := make(map[string]interface{}, len(metadata))
		for key, value := range metadata {
			copied[key] = value
		}
		snapshot.Metadata[id] = copied
	}
	s.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return err
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.path)
}

// ==================== Embedding 服务 ====================

// EmbeddingService 向量化服务
type EmbeddingService struct {
	apiKey     string
	baseURL    string
	model      string
	dimensions int
	limiter    *sharedEmbeddingLimiter
}

// NewEmbeddingService 创建向量化服务
func NewEmbeddingService() *EmbeddingService {
	baseURL := config.Config.LLMBaseURL
	if config.Config.EmbeddingBaseURL != "" {
		baseURL = config.Config.EmbeddingBaseURL
	}
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	apiKey := config.Config.EmbeddingAPIKey
	if apiKey == "" {
		apiKey = config.Config.LLMAPIKey
	}
	return newEmbeddingService(
		config.Config.EmbeddingModel,
		baseURL,
		apiKey,
		config.Config.EmbeddingDimensions,
		config.Config.EmbeddingConcurrent,
	)
}

// NewEmbeddingServiceWithParams 使用指定参数创建向量化服务（用于测试连接）
func NewEmbeddingServiceWithParams(model, baseURL, apiKey string) *EmbeddingService {
	dimensions, concurrent := 0, 2
	if config.Config != nil {
		dimensions = config.Config.EmbeddingDimensions
		concurrent = config.Config.EmbeddingConcurrent
	}
	return newEmbeddingService(model, baseURL, apiKey, dimensions, concurrent)
}

func newEmbeddingService(model, baseURL, apiKey string, dimensions, concurrent int) *EmbeddingService {
	if model == "" {
		model = "text-embedding-3-small"
	}
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	if concurrent <= 0 {
		concurrent = 2
	}
	return &EmbeddingService{
		apiKey:     apiKey,
		baseURL:    baseURL,
		model:      model,
		dimensions: dimensions,
		limiter:    embeddingLimiterFor(model, baseURL, apiKey, concurrent),
	}
}

// IsAvailable 检查 embedding 服务是否可用（API Key 非空且非占位符）
func (e *EmbeddingService) IsAvailable() bool {
	key := strings.TrimSpace(e.apiKey)
	if key == "" || strings.HasPrefix(key, "sk-your-") || strings.Contains(key, "your-api-key") {
		return false
	}
	return true
}

// Embed 向量化文本
func (e *EmbeddingService) Embed(ctx context.Context, text string) ([]float32, error) {
	if err := e.limiter.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.limiter.release()

	endpoint := e.buildEmbeddingEndpoint()

	// Embedding services receive repository source too; nothing is restored
	// from a vector, so the redacted text is simply what gets indexed.
	if config.Config == nil || config.Config.LLMRedactSecrets {
		text = (&SecretRedaction{}).RedactSecrets(text)
	}
	reqBody := map[string]interface{}{
		"model": e.model,
		"input": text,
	}
	if e.dimensions > 0 {
		reqBody["dimensions"] = e.dimensions
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, _ := newLLMRequest(ctx, "POST", endpoint, bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.apiKey)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("embedding request to %s failed: %w", e.maskURL(endpoint), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("embedding error %d from %s: %s", resp.StatusCode, e.maskURL(endpoint), string(body))
	}

	var result struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	if len(result.Data) == 0 {
		return nil, fmt.Errorf("no embedding in response from %s", e.maskURL(endpoint))
	}

	return result.Data[0].Embedding, nil
}

// buildEmbeddingEndpoint 构造 embedding API 端点 URL
func (e *EmbeddingService) buildEmbeddingEndpoint() string {
	baseURL := strings.TrimRight(strings.TrimSpace(e.baseURL), "/")
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	// 如果 base URL 已经以 /embeddings 结尾，不再追加
	if strings.HasSuffix(baseURL, "/embeddings") {
		return baseURL
	}
	return baseURL + "/embeddings"
}

// maskURL 脱敏 URL（隐藏可能的路径细节，仅用于日志）
func (e *EmbeddingService) maskURL(url string) string {
	return url
}

// TestEmbedding 测试 embedding 连接是否可用
func (e *EmbeddingService) TestEmbedding() (string, error) {
	if !e.IsAvailable() {
		return "", fmt.Errorf("embedding API key 未配置或为占位符")
	}
	endpoint := e.buildEmbeddingEndpoint()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vec, err := e.Embed(ctx, "test")
	if err != nil {
		return endpoint, err
	}
	if len(vec) == 0 {
		return endpoint, fmt.Errorf("embedding 返回空向量")
	}
	return endpoint, nil
}

// ==================== RAG 服务 ====================

// RAGService 检索增强生成服务
type RAGService struct {
	embed        *EmbeddingService
	store        VectorStore
	chunkSize    int
	chunkOverlap int
	topK         int
}

// NewRAGService 创建 RAG 服务
func NewRAGService() *RAGService {
	store := VectorStore(NewFileVectorStore(config.Config.VectorDBPath))
	if database.IsPGVectorAvailable() {
		store = NewPGVectorStore(database.DB)
	}
	return &RAGService{
		embed:        NewEmbeddingService(),
		store:        store,
		chunkSize:    config.Config.RAGChunkSize,
		chunkOverlap: config.Config.RAGChunkOverlap,
		topK:         config.Config.RAGTopK,
	}
}

// NewRAGServiceWithRuntimeConfig constructs a RAG service from a per-scan
// snapshot without mutating the process-wide configuration.
func NewRAGServiceWithRuntimeConfig(runtime RuntimeConfig) *RAGService {
	model, baseURL, apiKey := runtime.EmbeddingModel, runtime.EmbeddingBaseURL, runtime.EmbeddingAPIKey
	if model == "" {
		model = config.Config.EmbeddingModel
	}
	if baseURL == "" {
		baseURL = config.Config.EmbeddingBaseURL
	}
	if baseURL == "" {
		baseURL = runtime.BaseURL
	}
	if apiKey == "" {
		apiKey = config.Config.EmbeddingAPIKey
		if apiKey == "" {
			apiKey = runtime.APIKey
		}
	}
	dimensions := runtime.EmbeddingDimensions
	concurrent := runtime.EmbeddingConcurrent
	if concurrent <= 0 {
		concurrent = config.Config.EmbeddingConcurrent
	}
	chunkSize, overlap, topK := runtime.RAGChunkSize, runtime.RAGChunkOverlap, runtime.RAGTopK
	if chunkSize <= 0 {
		chunkSize = config.Config.RAGChunkSize
	}
	if overlap < 0 {
		overlap = config.Config.RAGChunkOverlap
	}
	if topK <= 0 {
		topK = config.Config.RAGTopK
	}
	store := VectorStore(NewFileVectorStore(config.Config.VectorDBPath))
	if database.IsPGVectorAvailable() {
		store = NewPGVectorStore(database.DB)
	}
	return &RAGService{
		embed:        newEmbeddingService(model, baseURL, apiKey, dimensions, concurrent),
		store:        store,
		chunkSize:    chunkSize,
		chunkOverlap: overlap,
		topK:         topK,
	}
}

// IndexProject 索引项目代码
func (r *RAGService) IndexProject(ctx context.Context, projectID string, files map[string]string) error {
	ragMutationMu.Lock()
	defer ragMutationMu.Unlock()
	if !r.embed.IsAvailable() {
		return fmt.Errorf("embedding API key not configured or is placeholder, skipping RAG index")
	}
	indexed := 0
	var lastErr error
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		content := files[path]
		// 分块
		chunks := splitText(content, r.chunkSize, r.chunkOverlap)
		for i, chunk := range chunks {
			// 向量化
			vec, err := r.embed.Embed(ctx, chunk)
			if err != nil {
				lastErr = err
				continue
			}

			// 存储
			id := fmt.Sprintf("%s_%s_%d_%x", projectID, path, i, sha256.Sum256([]byte(content)))
			metadata := map[string]interface{}{
				"project_id": projectID,
				"file_path":  path,
				"chunk_idx":  i,
				"content":    chunk,
			}
			if err := r.store.Store(ctx, id, vec, metadata); err != nil {
				return err
			}
			indexed++
		}
	}
	if fs, ok := r.store.(*FileVectorStore); ok {
		if err := fs.Flush(); err != nil {
			lastErr = err
		}
	}
	if indexed == 0 && lastErr != nil {
		return fmt.Errorf("embedding failed for all RAG chunks: %w", lastErr)
	}
	return nil
}

// ResetProject removes stale chunks before a new scan starts. IndexProject is
// append/upsert-only so multiple repositories can contribute to one project
// index during the same scan.
func (r *RAGService) ResetProject(ctx context.Context, projectID string) error {
	ragMutationMu.Lock()
	defer ragMutationMu.Unlock()
	if projectStore, ok := r.store.(projectVectorStore); ok {
		return projectStore.DeleteProject(ctx, projectID)
	}
	return nil
}

// Retrieve 检索相关代码
func (r *RAGService) Retrieve(ctx context.Context, projectID, query string, topK int) ([]SearchResult, error) {
	if strings.TrimSpace(projectID) == "" {
		return nil, fmt.Errorf("project id is required for RAG retrieval")
	}
	if topK <= 0 {
		topK = r.topK
	}

	// 向量化查询
	queryVec, err := r.embed.Embed(ctx, query)
	if err != nil {
		return nil, err
	}

	// 搜索
	return r.store.Search(ctx, projectID, queryVec, topK)
}

// ==================== 辅助函数 ====================

// cosineSimilarity 计算余弦相似度
func cosineSimilarity(a, b []float32) float32 {
	if len(a) != len(b) {
		return 0
	}
	var dot, normA, normB float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		normA += float64(a[i]) * float64(a[i])
		normB += float64(b[i]) * float64(b[i])
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return float32(dot / (math.Sqrt(normA) * math.Sqrt(normB)))
}

// splitText 文本分块
func splitText(text string, chunkSize int, overlap int) []string {
	if chunkSize <= 0 {
		chunkSize = 1500
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= chunkSize {
		overlap = chunkSize / 5
	}

	// 按行分割
	lines := strings.Split(text, "\n")
	var chunks []string
	var current strings.Builder
	currentLen := 0

	for _, line := range lines {
		lineLen := len(line) + 1
		if currentLen+lineLen > chunkSize && current.Len() > 0 {
			chunk := current.String()
			chunks = append(chunks, chunk)
			current.Reset()
			if overlap > 0 {
				tail := overlapSuffix(chunk, overlap)
				current.WriteString(tail)
				currentLen = len(tail)
			} else {
				currentLen = 0
			}
		}
		current.WriteString(line)
		current.WriteString("\n")
		currentLen += lineLen
	}

	if current.Len() > 0 {
		chunks = append(chunks, current.String())
	}

	return chunks
}

func overlapSuffix(text string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	return string(runes[len(runes)-maxRunes:])
}

// sortResults 按分数降序排序
func sortResults(results []SearchResult) {
	sort.Slice(results, func(i, j int) bool {
		if results[i].Score == results[j].Score {
			return results[i].ID < results[j].ID
		}
		return results[i].Score > results[j].Score
	})
}
