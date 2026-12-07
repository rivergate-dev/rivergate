package postgres

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rivergate-dev/rivergate/internal/platform/config"
)

func NewPool(ctx context.Context, cfg config.Database, tracers ...pgx.QueryTracer) (*pgxpool.Pool, error) {
	dsn := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cfg.User, cfg.Secret()),
		Host:   net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Path:   cfg.Name,
	}
	q := dsn.Query()
	q.Set("sslmode", cfg.SSLMode)
	q.Set("application_name", "rivergate")
	dsn.RawQuery = q.Encode()

	poolConfig, err := pgxpool.ParseConfig(dsn.String())
	if err != nil {
		return nil, err
	}
	poolConfig.MaxConns = 12
	poolConfig.MinConns = 1
	poolConfig.MaxConnLifetime = 30 * time.Minute
	poolConfig.MaxConnIdleTime = 5 * time.Minute
	poolConfig.HealthCheckPeriod = 30 * time.Second
	if len(tracers) > 0 {
		poolConfig.ConnConfig.Tracer = tracers[0]
	}
	if cfg.SSLMode == "verify-full" || cfg.SSLMode == "verify-ca" {
		if poolConfig.ConnConfig.TLSConfig == nil {
			poolConfig.ConnConfig.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			poolConfig.ConnConfig.TLSConfig.MinVersion = tls.VersionTLS12
		}
	}
	return pgxpool.NewWithConfig(ctx, poolConfig)
}
