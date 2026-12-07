//go:build integration

package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/rivergate-dev/rivergate/internal/platform/cache"
	"github.com/rivergate-dev/rivergate/internal/platform/config"
	"github.com/rivergate-dev/rivergate/internal/platform/database"
	"github.com/rivergate-dev/rivergate/internal/platform/migrations"
)

func TestPostgreSQLAndRedisAreReachable(t *testing.T) {
	if os.Getenv("RIVERGATE_INTEGRATION") != "1" {
		t.Skip("set RIVERGATE_INTEGRATION=1 to run dependency integration tests")
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Redis.Addr == "" {
		t.Fatal("REDIS_ADDR is required for integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := postgres.NewPool(ctx, cfg.Database)
	if err != nil {
		t.Fatal("create PostgreSQL pool")
	}
	defer db.Close()
	if err := db.Ping(ctx); err != nil {
		t.Fatal("ping PostgreSQL")
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("apply PostgreSQL migrations: %v", err)
	}
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("verify PostgreSQL migrations are idempotent: %v", err)
	}

	cache := redispool.New(cfg.Redis)
	defer cache.Close()
	if err := cache.Ping(ctx); err != nil {
		t.Fatal("ping Redis")
	}
}
