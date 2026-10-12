package scan

import (
	"log"
	"sync"
)

// EventType 定义事件类型
type EventType string

const (
	EventLog        EventType = "LogEvent"
	EventToken      EventType = "TokenEvent"
	EventTaskStatus EventType = "TaskStatusEvent"
	EventFinding    EventType = "FindingEvent"
)

// Event 接口
type Event interface {
	Type() EventType
}

// LogEvent 记录日志
type LogEvent struct {
	TaskID  string
	Message string
}

func (e LogEvent) Type() EventType { return EventLog }

// TokenEvent 记录 Token 消耗
type TokenEvent struct {
	TaskID    string
	AgentName string
	Tokens    int
}

func (e TokenEvent) Type() EventType { return EventToken }

// TaskStatusEvent 记录任务状态流转
type TaskStatusEvent struct {
	TaskID string
	Status string
	Phase  string
}

func (e TaskStatusEvent) Type() EventType { return EventTaskStatus }

// FindingEvent 记录扫描发现的漏洞
type FindingEvent struct {
	TaskID   string
	FilePath string
	LineNum  int
	Detail   string
}

func (e FindingEvent) Type() EventType { return EventFinding }

// EventHandler 事件处理函数
type EventHandler func(Event)

// EventBus 事件总线
type EventBus struct {
	mu       sync.RWMutex
	handlers map[EventType][]EventHandler
}

var GlobalEventBus = NewEventBus()

// NewEventBus 创建一个新的 EventBus
func NewEventBus() *EventBus {
	return &EventBus{
		handlers: make(map[EventType][]EventHandler),
	}
}

// Subscribe 订阅特定类型的事件
func (b *EventBus) Subscribe(eventType EventType, handler EventHandler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventType] = append(b.handlers[eventType], handler)
}

// Publish 发布事件到所有订阅者
func (b *EventBus) Publish(event Event) {
	b.mu.RLock()
	handlers := b.handlers[event.Type()]
	b.mu.RUnlock()

	for _, handler := range handlers {
		// 为了不阻塞发布者，可以异步执行 handler
		go func(h EventHandler, e Event) {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[EventBus] recovered from panic in handler: %v", r)
				}
			}()
			h(e)
		}(handler, event)
	}
}
