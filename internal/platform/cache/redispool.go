package redispool

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/rivergate-dev/rivergate/internal/platform/config"
)

type Client struct {
	client *redis.Client
}

func New(cfg config.Redis) *Client {
	options := &redis.Options{
		Addr:         cfg.Addr,
		Password:     cfg.Secret(),
		DB:           cfg.DB,
		DialTimeout:  3 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
		PoolTimeout:  4 * time.Second,
	}
	if cfg.TLS {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &Client{client: redis.NewClient(options)}
}

func (c *Client) Instrument(hook redis.Hook) {
	if c != nil && c.client != nil && hook != nil {
		c.client.AddHook(hook)
	}
}

func (c *Client) PoolTelemetrySnapshot() (total, idle, pending, hits, misses, timeouts uint64, wait time.Duration) {
	if c == nil || c.client == nil {
		return
	}
	stats := c.client.PoolStats()
	return uint64(stats.TotalConns), uint64(stats.IdleConns), uint64(stats.PendingRequests),
		uint64(stats.Hits), uint64(stats.Misses), uint64(stats.Timeouts), time.Duration(stats.WaitDurationNs)
}

func (c *Client) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}

func (c *Client) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	return c.client.SetNX(ctx, key, value, ttl).Result()
}

// GetDel atomically consumes a short-lived, single-use auth-flow value.
func (c *Client) GetDel(ctx context.Context, key string) ([]byte, error) {
	value, err := c.client.GetDel(ctx, key).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	return value, err
}

func (c *Client) Close() error {
	return c.client.Close()
}
