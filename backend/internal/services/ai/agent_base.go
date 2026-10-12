package ai

import (
	"context"
)

// BaseAgent 定义基础 Agent 接口
type BaseAgent interface {
	Name() string
	Run(ctx context.Context, input map[string]interface{}) (map[string]interface{}, error)
}

// BrainContext 共享的大脑上下文，供多个 Agent 使用
type BrainContext struct {
	TaskID    string
	ProjectID string
	Language  string
	RootPath  string
	Files     []string
	SharedKV  map[string]interface{}
}

// NewBrainContext 初始化上下文
func NewBrainContext(taskID, projectID, lang, root string, files []string) *BrainContext {
	return &BrainContext{
		TaskID:    taskID,
		ProjectID: projectID,
		Language:  lang,
		RootPath:  root,
		Files:     files,
		SharedKV:  make(map[string]interface{}),
	}
}
