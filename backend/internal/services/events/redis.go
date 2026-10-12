package events

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aicr/platform/internal/config"
	"github.com/redis/go-redis/v9"
)

var (
	clientOnce       sync.Once
	client           *redis.Client
	unavailableUntil atomic.Int64
)

func Client() *redis.Client {
	clientOnce.Do(func() {
		if config.Config == nil {
			return
		}
		client = redis.NewClient(&redis.Options{
			Addr:     config.Config.RedisAddr(),
			Password: config.Config.RedisPassword,
			DB:       config.Config.RedisDB,
		})
	})
	return client
}

func ScanChannel(taskID string) string {
	return "aicr:scan:" + strings.TrimSpace(taskID)
}

func PublishScanEvent(ctx context.Context, taskID string, event map[string]interface{}) {
	if strings.TrimSpace(taskID) == "" || Client() == nil {
		return
	}
	if time.Now().UnixNano() < unavailableUntil.Load() {
		return
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	publishCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := Client().Publish(publishCtx, ScanChannel(taskID), payload).Err(); err != nil {
		// Redis is an optional delivery accelerator; durable DB events remain
		// authoritative when Redis is temporarily unavailable.
		unavailableUntil.Store(time.Now().Add(5 * time.Second).UnixNano())
		return
	}
	_ = Client().Set(publishCtx, "aicr:scan:state:"+strings.TrimSpace(taskID), payload, 30*time.Minute).Err()
}

func GetScanState(ctx context.Context, taskID string) (map[string]interface{}, error) {
	if Client() == nil {
		return nil, fmt.Errorf("redis is not configured")
	}
	payload, err := Client().Get(ctx, "aicr:scan:state:"+strings.TrimSpace(taskID)).Result()
	if err != nil {
		return nil, err
	}
	state := map[string]interface{}{}
	if err := json.Unmarshal([]byte(payload), &state); err != nil {
		return nil, err
	}
	return state, nil
}

func SubscribeScan(ctx context.Context, taskID string) (*redis.PubSub, error) {
	if Client() == nil {
		return nil, fmt.Errorf("redis is not configured")
	}
	pubsub := Client().Subscribe(ctx, ScanChannel(taskID))
	if _, err := pubsub.Receive(ctx); err != nil {
		_ = pubsub.Close()
		return nil, err
	}
	return pubsub, nil
}
