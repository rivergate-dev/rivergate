package redispool

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/rivergate-dev/rivergate/internal/config"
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

func (c *Client) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}

func (c *Client) Close() error {
	return c.client.Close()
}
