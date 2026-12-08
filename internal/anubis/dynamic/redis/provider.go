// Package redis implements Redis ACL users managed as ANUBIS dynamic leases.
package redis

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	redisv9 "github.com/redis/go-redis/v9"
	dynamiccredentials "github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
)

const operationTimeout = 15 * time.Second

var allowedCommands = map[string]struct{}{
	"get": {}, "set": {}, "del": {}, "exists": {}, "expire": {}, "ttl": {},
	"incr": {}, "decr": {}, "hget": {}, "hset": {}, "hdel": {}, "lrange": {},
	"lpush": {}, "rpush": {}, "sadd": {}, "srem": {}, "smembers": {}, "zadd": {},
	"zrange": {}, "zrem": {}, "mget": {}, "mset": {},
}

type Config struct {
	Addr      string   `json:"address"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	DB        int      `json:"database"`
	TLS       bool     `json:"tls"`
	KeyPrefix string   `json:"key_prefix"`
	Commands  []string `json:"commands"`
}

func (Config) String() string   { return "<Redis dynamic credential config redacted>" }
func (Config) GoString() string { return "<Redis dynamic credential config redacted>" }

type Provider struct {
	config Config
	client *redisv9.Client
	target dynamiccredentials.Target
}

func (*Provider) String() string   { return "<Redis dynamic credential provider redacted>" }
func (*Provider) GoString() string { return "<Redis dynamic credential provider redacted>" }

func New(config Config, allowInsecureDevelopment bool, allowedTargets []string) (*Provider, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(config.Addr))
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || host == "" || port < 1 || port > 65535 || config.DB < 0 ||
		config.Username == "" || config.Password == "" || len(config.Password) > 4096 || !validPrefix(config.KeyPrefix) ||
		!targetAllowed(host, port, allowedTargets) {
		return nil, errors.New("invalid or non-allowlisted Redis dynamic credential configuration")
	}
	if !config.TLS && !allowInsecureDevelopment {
		return nil, errors.New("Redis credential target requires TLS")
	}
	commands, err := normalizeCommands(config.Commands)
	if err != nil {
		return nil, err
	}
	config.Commands = commands
	options := &redisv9.Options{Addr: net.JoinHostPort(host, portText), Username: config.Username,
		Password: config.Password, DB: config.DB, DialTimeout: operationTimeout, ReadTimeout: operationTimeout,
		WriteTimeout: operationTimeout, MaxRetries: 1}
	if config.TLS {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	client := redisv9.NewClient(options)
	return &Provider{config: config, client: client, target: dynamiccredentials.Target{Host: host,
		Port: uint16(port), Database: strconv.Itoa(config.DB)}}, nil
}

func (p *Provider) Target() dynamiccredentials.Target { return p.target }

func (p *Provider) ValidateTarget(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := p.client.Ping(ctx).Err(); err != nil {
		return errors.New("connect to Redis credential target")
	}
	probeUser := "rg_anubis_probe_" + strconv.FormatInt(time.Now().UnixNano(), 16)
	if err := p.client.ACLSetUser(ctx, probeUser, "reset", "off").Err(); err != nil {
		return errors.New("validate Redis ACL user management")
	}
	defer p.client.ACLDelUser(ctx, probeUser)
	if err := p.client.Do(ctx, "CLIENT", "KILL", "USER", probeUser).Err(); err != nil {
		return errors.New("validate Redis client revocation support")
	}
	if err := p.client.ACLDelUser(ctx, probeUser).Err(); err != nil {
		return errors.New("validate Redis ACL user cleanup")
	}
	return nil
}

func (p *Provider) Issue(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	return p.setUser(ctx, request)
}

func (p *Provider) Renew(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	return p.setUser(ctx, request)
}

func (p *Provider) setUser(ctx context.Context, request dynamiccredentials.IssueRequest) error {
	if err := dynamiccredentials.ValidateIssueRequest(request, time.Now()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	args := []string{"reset", "on", ">" + string(request.Password), "~" + p.config.KeyPrefix + "*"}
	for _, command := range p.config.Commands {
		args = append(args, "+"+command)
	}
	if err := p.client.ACLSetUser(ctx, redisUsername(request.LeaseID), args...).Err(); err != nil {
		return errors.New("create or renew Redis dynamic credential")
	}
	if err := p.client.Do(ctx, "CLIENT", "KILL", "USER", redisUsername(request.LeaseID)).Err(); err != nil {
		return errors.New("replace active Redis dynamic credential sessions")
	}
	return nil
}

func (p *Provider) Revoke(ctx context.Context, leaseID string) error {
	if !validLeaseID(leaseID) {
		return dynamiccredentials.ErrInvalidLease
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := p.client.Do(ctx, "CLIENT", "KILL", "USER", redisUsername(leaseID)).Err(); err != nil {
		return errors.New("terminate Redis dynamic credential sessions")
	}
	if err := p.client.ACLDelUser(ctx, redisUsername(leaseID)).Err(); err != nil {
		return errors.New("revoke Redis dynamic credential")
	}
	return nil
}

func (p *Provider) Close() error { return p.client.Close() }

func normalizeCommands(commands []string) ([]string, error) {
	if len(commands) == 0 {
		return []string{"get", "set"}, nil
	}
	if len(commands) > 32 {
		return nil, errors.New("Redis dynamic credential command allowlist is too large")
	}
	seen := make(map[string]bool, len(commands))
	result := make([]string, 0, len(commands))
	for _, command := range commands {
		command = strings.ToLower(strings.TrimSpace(command))
		if _, ok := allowedCommands[command]; !ok || seen[command] {
			return nil, errors.New("Redis dynamic credential command is not allowed")
		}
		seen[command] = true
		result = append(result, command)
	}
	return result, nil
}

func validPrefix(prefix string) bool {
	if len(prefix) < 1 || len(prefix) > 128 {
		return false
	}
	for _, r := range prefix {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:/-", r)) {
			return false
		}
	}
	return true
}

func targetAllowed(host string, port int, allowed []string) bool {
	requested := net.JoinHostPort(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), strconv.Itoa(port))
	for _, candidate := range allowed {
		if strings.EqualFold(candidate, requested) {
			return true
		}
	}
	return false
}

func redisUsername(leaseID string) string { return "rg_" + leaseID }

func validLeaseID(leaseID string) bool {
	if len(leaseID) != 32 {
		return false
	}
	for _, r := range leaseID {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// ParseConfig reads the encrypted-at-rest JSON configuration for the factory.
func ParseConfig(raw string) (Config, error) {
	var config Config
	if len(raw) == 0 || len(raw) > 8192 || json.Unmarshal([]byte(raw), &config) != nil {
		return Config{}, errors.New("invalid Redis dynamic credential configuration")
	}
	return config, nil
}

var _ dynamiccredentials.Provider = (*Provider)(nil)
