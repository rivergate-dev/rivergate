package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxConfigFileSize = 1 << 20

// Config contains non-secret settings and the contents loaded from secret files.
// Do not log this structure or add a formatter that prints its fields.
type Config struct {
	Environment                     string             `json:"environment"`
	HTTPAddr                        string             `json:"http_addr"`
	PublicBaseURL                   string             `json:"public_base_url"`
	DashboardURL                    string             `json:"dashboard_url"`
	WorkerHealthAddr                string             `json:"worker_health_addr"`
	MetricsAddr                     string             `json:"metrics_addr"`
	WorkerMetricsAddr               string             `json:"worker_metrics_addr"`
	WorkerHealthURL                 string             `json:"worker_health_url"`
	LogLevel                        string             `json:"log_level"`
	LogFormat                       string             `json:"log_format"`
	RootKeyProvider                 string             `json:"root_key_provider"`
	AnubisCryptoMode                string             `json:"anubis_crypto_mode"`
	RootKeyDir                      string             `json:"root_key_dir"`
	RootKMSKeyID                    string             `json:"root_kms_key_id"`
	RootKMSKeyVersion               uint32             `json:"root_kms_key_version"`
	RootKMSAWSRegion                string             `json:"root_kms_aws_region"`
	RootKMSRetainedKeys             []RootKeyReference `json:"root_kms_retained_keys"`
	AuditSigningKeyFile             string             `json:"audit_signing_key_file"`
	PlatformBackupDir               string             `json:"platform_backup_dir"`
	PlatformBackupKeyFile           string             `json:"platform_backup_key_file"`
	PlatformBackupInterval          Duration           `json:"platform_backup_interval"`
	PlatformBackupRetention         int                `json:"platform_backup_retention"`
	PlatformRestoreDatabase         string             `json:"platform_restore_database"`
	DynamicCredentialAllowedTargets []string           `json:"dynamic_credential_allowed_targets"`
	AuditCheckpointInterval         Duration           `json:"audit_checkpoint_interval"`
	ReadHeaderTimeout               Duration           `json:"read_header_timeout"`
	ReadTimeout                     Duration           `json:"read_timeout"`
	WriteTimeout                    Duration           `json:"write_timeout"`
	IdleTimeout                     Duration           `json:"idle_timeout"`
	ShutdownTimeout                 Duration           `json:"shutdown_timeout"`
	Database                        Database           `json:"database"`
	Redis                           Redis              `json:"redis"`
}

// RootKeyReference allows unwrap of records protected by an older cloud KMS key.
type RootKeyReference struct {
	ID      string `json:"id"`
	Version uint32 `json:"version"`
}

type Duration time.Duration

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("duration values must be strings such as 15s")
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return errors.New("duration value is invalid")
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Std() time.Duration { return time.Duration(d) }

type Database struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Name         string `json:"name"`
	User         string `json:"user"`
	PasswordFile string `json:"password_file"`
	SSLMode      string `json:"ssl_mode"`
	password     string
}

type Redis struct {
	Addr         string `json:"addr"`
	PasswordFile string `json:"password_file"`
	password     string
	DB           int  `json:"db"`
	TLS          bool `json:"tls"`
}

func (cfg Database) Secret() string { return cfg.password }
func (cfg Redis) Secret() string    { return cfg.password }

func (Database) String() string { return "<PostgreSQL configuration redacted>" }
func (Redis) String() string    { return "<Redis configuration redacted>" }

func (Database) LogValue() slog.Value { return slog.StringValue("<PostgreSQL configuration redacted>") }
func (Redis) LogValue() slog.Value    { return slog.StringValue("<Redis configuration redacted>") }

func (cfg Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("environment", cfg.Environment),
		slog.String("http_addr", cfg.HTTPAddr),
		slog.String("worker_health_addr", cfg.WorkerHealthAddr),
		slog.String("log_level", cfg.LogLevel),
		slog.String("log_format", cfg.LogFormat),
		slog.String("database_host", cfg.Database.Host),
		slog.Int("database_port", cfg.Database.Port),
		slog.String("database_name", cfg.Database.Name),
		slog.String("redis_addr", cfg.Redis.Addr),
	)
}

func (Config) String() string { return "<rivergate configuration redacted>" }

func Load() (Config, error) {
	cfg := Config{
		Environment:             "development",
		HTTPAddr:                ":8080",
		PublicBaseURL:           "http://127.0.0.1:8080",
		DashboardURL:            "http://127.0.0.1:5173",
		WorkerHealthAddr:        ":8081",
		MetricsAddr:             "127.0.0.1:9464",
		WorkerMetricsAddr:       "127.0.0.1:9465",
		LogLevel:                "info",
		LogFormat:               "json",
		RootKeyProvider:         "local",
		AnubisCryptoMode:        "hybrid",
		AuditCheckpointInterval: Duration(5 * time.Minute),
		PlatformBackupInterval:  Duration(24 * time.Hour),
		PlatformBackupRetention: 14,
		ReadHeaderTimeout:       Duration(5 * time.Second),
		ReadTimeout:             Duration(15 * time.Second),
		WriteTimeout:            Duration(30 * time.Second),
		IdleTimeout:             Duration(60 * time.Second),
		ShutdownTimeout:         Duration(10 * time.Second),
		Database: Database{
			Port:    5432,
			SSLMode: "verify-full",
		},
	}

	if path := strings.TrimSpace(os.Getenv("RIVERGATE_CONFIG_FILE")); path != "" {
		if err := loadFile(&cfg, path); err != nil {
			return Config{}, err
		}
	}
	if err := applyEnvironment(&cfg); err != nil {
		return Config{}, err
	}
	if err := loadPasswords(&cfg); err != nil {
		return Config{}, err
	}
	allowedTargets, err := normalizeAllowedTargets(cfg.DynamicCredentialAllowedTargets)
	if err != nil {
		return Config{}, err
	}
	cfg.DynamicCredentialAllowedTargets = allowedTargets
	if err := validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func loadFile(cfg *Config, path string) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("open configuration file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileSize+1))
	if err != nil {
		return fmt.Errorf("read configuration file: %w", err)
	}
	if len(data) > maxConfigFileSize {
		return errors.New("configuration file exceeds 1 MiB limit")
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("decode configuration file: %w", err)
	}
	for legacy, current := range map[string]string{
		"osiris_backup_dir":       "platform_backup_dir",
		"osiris_backup_key_file":  "platform_backup_key_file",
		"osiris_backup_interval":  "platform_backup_interval",
		"osiris_backup_retention": "platform_backup_retention",
		"osiris_restore_database": "platform_restore_database",
	} {
		if _, exists := values[current]; !exists {
			if old, ok := values[legacy]; ok {
				values[current] = old
			}
		}
		delete(values, legacy)
	}
	normalized, err := json.Marshal(values)
	if err != nil {
		return fmt.Errorf("normalize configuration file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(normalized))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("decode configuration file: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("configuration file must contain one JSON document")
		}
		return fmt.Errorf("decode configuration file: %w", err)
	}
	return nil
}

func applyEnvironment(cfg *Config) error {
	setString := func(key string, dst *string) {
		if value, ok := os.LookupEnv(key); ok {
			*dst = strings.TrimSpace(value)
		}
	}
	setRenamedString := func(current, legacy string, dst *string) {
		if value, ok := os.LookupEnv(current); ok {
			*dst = strings.TrimSpace(value)
			return
		}
		if value, ok := os.LookupEnv(legacy); ok {
			*dst = strings.TrimSpace(value)
		}
	}
	setString("RIVERGATE_ENV", &cfg.Environment)
	setString("HTTP_ADDR", &cfg.HTTPAddr)
	setString("PUBLIC_BASE_URL", &cfg.PublicBaseURL)
	setString("DASHBOARD_URL", &cfg.DashboardURL)
	setString("WORKER_HEALTH_ADDR", &cfg.WorkerHealthAddr)
	setString("METRICS_ADDR", &cfg.MetricsAddr)
	setString("WORKER_METRICS_ADDR", &cfg.WorkerMetricsAddr)
	setString("WORKER_HEALTH_URL", &cfg.WorkerHealthURL)
	setString("LOG_LEVEL", &cfg.LogLevel)
	setString("LOG_FORMAT", &cfg.LogFormat)
	setString("ROOT_KEY_DIR", &cfg.RootKeyDir)
	setString("ROOT_KEY_PROVIDER", &cfg.RootKeyProvider)
	setString("ANUBIS_CRYPTO_MODE", &cfg.AnubisCryptoMode)
	setString("ROOT_KMS_KEY_ID", &cfg.RootKMSKeyID)
	setString("ROOT_KMS_AWS_REGION", &cfg.RootKMSAWSRegion)
	if value, ok := os.LookupEnv("ROOT_KMS_RETAINED_KEYS"); ok {
		var retained []RootKeyReference
		if err := json.Unmarshal([]byte(value), &retained); err != nil {
			return errors.New("ROOT_KMS_RETAINED_KEYS must be a JSON array of key references")
		}
		cfg.RootKMSRetainedKeys = retained
	}
	if value, ok := os.LookupEnv("ROOT_KMS_KEY_VERSION"); ok {
		version, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil || version == 0 {
			return errors.New("ROOT_KMS_KEY_VERSION must be a positive integer")
		}
		cfg.RootKMSKeyVersion = uint32(version)
	}
	setString("AUDIT_SIGNING_KEY_FILE", &cfg.AuditSigningKeyFile)
	setRenamedString("PLATFORM_BACKUP_DIR", "OSIRIS_BACKUP_DIR", &cfg.PlatformBackupDir)
	setRenamedString("PLATFORM_BACKUP_KEY_FILE", "OSIRIS_BACKUP_KEY_FILE", &cfg.PlatformBackupKeyFile)
	setRenamedString("PLATFORM_RESTORE_DATABASE", "OSIRIS_RESTORE_DATABASE", &cfg.PlatformRestoreDatabase)
	if value, ok := os.LookupEnv("DYNAMIC_CREDENTIAL_ALLOWED_TARGETS"); ok {
		cfg.DynamicCredentialAllowedTargets = splitAllowedTargets(value)
	}
	setString("DATABASE_HOST", &cfg.Database.Host)
	setString("DATABASE_NAME", &cfg.Database.Name)
	setString("DATABASE_USER", &cfg.Database.User)
	setString("DATABASE_PASSWORD_FILE", &cfg.Database.PasswordFile)
	setString("DATABASE_SSLMODE", &cfg.Database.SSLMode)
	setString("REDIS_ADDR", &cfg.Redis.Addr)
	setString("REDIS_PASSWORD_FILE", &cfg.Redis.PasswordFile)
	for key, dst := range map[string]*Duration{
		"HTTP_READ_HEADER_TIMEOUT":  &cfg.ReadHeaderTimeout,
		"HTTP_READ_TIMEOUT":         &cfg.ReadTimeout,
		"HTTP_WRITE_TIMEOUT":        &cfg.WriteTimeout,
		"HTTP_IDLE_TIMEOUT":         &cfg.IdleTimeout,
		"SHUTDOWN_TIMEOUT":          &cfg.ShutdownTimeout,
		"AUDIT_CHECKPOINT_INTERVAL": &cfg.AuditCheckpointInterval,
		"PLATFORM_BACKUP_INTERVAL":  &cfg.PlatformBackupInterval,
	} {
		value, ok := os.LookupEnv(key)
		if !ok && key == "PLATFORM_BACKUP_INTERVAL" {
			value, ok = os.LookupEnv("OSIRIS_BACKUP_INTERVAL")
		}
		if ok {
			parsed, err := time.ParseDuration(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("%s must be a duration such as 15s", key)
			}
			*dst = Duration(parsed)
		}
	}
	value, ok := os.LookupEnv("PLATFORM_BACKUP_RETENTION")
	if !ok {
		value, ok = os.LookupEnv("OSIRIS_BACKUP_RETENTION")
	}
	if ok {
		retention, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return errors.New("PLATFORM_BACKUP_RETENTION must be an integer")
		}
		cfg.PlatformBackupRetention = retention
	}

	if value, ok := os.LookupEnv("DATABASE_PORT"); ok {
		port, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return errors.New("DATABASE_PORT must be an integer")
		}
		cfg.Database.Port = port
	}
	if value, ok := os.LookupEnv("REDIS_DB"); ok {
		db, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return errors.New("REDIS_DB must be an integer")
		}
		cfg.Redis.DB = db
	}
	if value, ok := os.LookupEnv("REDIS_TLS"); ok {
		tlsEnabled, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return errors.New("REDIS_TLS must be true or false")
		}
		cfg.Redis.TLS = tlsEnabled
	}
	return nil
}

func splitAllowedTargets(value string) []string {
	parts := strings.Split(value, ",")
	targets := make([]string, 0, len(parts))
	for _, part := range parts {
		if target := strings.TrimSpace(part); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

func normalizeAllowedTargets(targets []string) ([]string, error) {
	normalized := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		host, portText, err := net.SplitHostPort(strings.TrimSpace(target))
		port, portErr := strconv.Atoi(portText)
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if err != nil || portErr != nil || port < 1 || port > 65535 || !validHostAllowlistEntry(host) {
			return nil, errors.New("DYNAMIC_CREDENTIAL_ALLOWED_TARGETS must contain exact host:port targets without wildcards")
		}
		canonical := net.JoinHostPort(host, strconv.Itoa(port))
		if _, exists := seen[canonical]; !exists {
			seen[canonical] = struct{}{}
			normalized = append(normalized, canonical)
		}
	}
	return normalized, nil
}

func validHostAllowlistEntry(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func loadPasswords(cfg *Config) error {
	var err error
	if cfg.Database.PasswordFile != "" {
		cfg.Database.password, err = readSecretFile(cfg.Database.PasswordFile, cfg.Environment == "production")
		if err != nil {
			return fmt.Errorf("load database password file: %w", err)
		}
	}
	if cfg.Redis.PasswordFile != "" {
		cfg.Redis.password, err = readSecretFile(cfg.Redis.PasswordFile, cfg.Environment == "production")
		if err != nil {
			return fmt.Errorf("load Redis password file: %w", err)
		}
	}
	return nil
}

func readSecretFile(path string, production bool) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", errors.New("secret file is unavailable")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("secret file must be a regular file")
	}
	if production && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("production secret file permissions are too broad")
	}
	if info.Size() == 0 || info.Size() > 64*1024 {
		return "", errors.New("secret file has an invalid size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("secret file cannot be read")
	}
	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", errors.New("secret file is empty")
	}
	return value, nil
}

func validate(cfg Config) error {
	switch cfg.AnubisCryptoMode {
	case "classical", "post-quantum", "hybrid":
	default:
		return errors.New("ANUBIS_CRYPTO_MODE must be classical, post-quantum, or hybrid")
	}
	switch cfg.Environment {
	case "development", "test", "production":
	default:
		return errors.New("RIVERGATE_ENV must be development, test, or production")
	}
	switch strings.ToLower(cfg.RootKeyProvider) {
	case "local":
	case "aws":
		if cfg.RootKMSKeyID == "" || cfg.RootKMSKeyVersion == 0 || cfg.RootKMSAWSRegion == "" {
			return errors.New("ROOT_KMS_KEY_ID, ROOT_KMS_KEY_VERSION, and ROOT_KMS_AWS_REGION are required for AWS KMS")
		}
	case "gcp", "google", "azure", "azure-key-vault":
		if cfg.RootKMSKeyID == "" || cfg.RootKMSKeyVersion == 0 {
			return errors.New("ROOT_KMS_KEY_ID and ROOT_KMS_KEY_VERSION are required for external KMS")
		}
	default:
		return errors.New("ROOT_KEY_PROVIDER must be local, aws, gcp, or azure")
	}
	for _, ref := range cfg.RootKMSRetainedKeys {
		if strings.TrimSpace(ref.ID) == "" || ref.Version == 0 {
			return errors.New("ROOT_KMS_RETAINED_KEYS contains an invalid key reference")
		}
	}
	if _, _, err := net.SplitHostPort(cfg.HTTPAddr); err != nil {
		return errors.New("HTTP_ADDR must be a host:port address")
	}
	if cfg.Environment == "production" {
		if _, _, err := net.SplitHostPort(cfg.WorkerHealthAddr); err != nil {
			return errors.New("WORKER_HEALTH_ADDR must be a host:port address")
		}
	}
	for name, address := range map[string]string{"METRICS_ADDR": cfg.MetricsAddr, "WORKER_METRICS_ADDR": cfg.WorkerMetricsAddr} {
		if address != "" {
			if _, _, err := net.SplitHostPort(address); err != nil {
				return fmt.Errorf("%s must be a host:port address or empty to disable metrics scraping", name)
			}
		}
	}
	if err := validateWorkerHealthURL(cfg); err != nil {
		return err
	}
	if cfg.Database.Host == "" || cfg.Database.Name == "" || cfg.Database.User == "" {
		return errors.New("DATABASE_HOST, DATABASE_NAME, and DATABASE_USER are required")
	}
	if err := validateDashboardURL(cfg); err != nil {
		return err
	}
	if err := validatePublicBaseURL(cfg); err != nil {
		return err
	}
	if cfg.Database.Port < 1 || cfg.Database.Port > 65535 {
		return errors.New("DATABASE_PORT must be between 1 and 65535")
	}
	if cfg.Database.PasswordFile == "" {
		return errors.New("DATABASE_PASSWORD_FILE is required; provide credentials through a protected file")
	}
	switch cfg.Database.SSLMode {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return errors.New("DATABASE_SSLMODE must be disable, require, verify-ca, or verify-full")
	}
	if cfg.Environment == "production" && cfg.Database.SSLMode != "verify-ca" && cfg.Database.SSLMode != "verify-full" {
		return errors.New("production requires DATABASE_SSLMODE=verify-ca or verify-full")
	}
	if cfg.Redis.Addr != "" {
		if _, _, err := net.SplitHostPort(cfg.Redis.Addr); err != nil {
			return errors.New("REDIS_ADDR must be a host:port address")
		}
		if cfg.Redis.DB < 0 {
			return errors.New("REDIS_DB must not be negative")
		}
		if cfg.Redis.PasswordFile == "" {
			return errors.New("REDIS_PASSWORD_FILE is required when REDIS_ADDR is configured")
		}
	} else if cfg.Redis.PasswordFile != "" {
		return errors.New("REDIS_ADDR is required when REDIS_PASSWORD_FILE is configured")
	}
	for name, d := range map[string]time.Duration{
		"read header timeout":       cfg.ReadHeaderTimeout.Std(),
		"read timeout":              cfg.ReadTimeout.Std(),
		"write timeout":             cfg.WriteTimeout.Std(),
		"idle timeout":              cfg.IdleTimeout.Std(),
		"shutdown timeout":          cfg.ShutdownTimeout.Std(),
		"audit checkpoint interval": cfg.AuditCheckpointInterval.Std(),
	} {
		if d <= 0 {
			return fmt.Errorf("%s must be positive", name)
		}
	}
	if cfg.PlatformBackupDir != "" || cfg.PlatformBackupKeyFile != "" {
		if cfg.PlatformBackupDir == "" || cfg.PlatformBackupKeyFile == "" || !filepath.IsAbs(cfg.PlatformBackupDir) || !filepath.IsAbs(cfg.PlatformBackupKeyFile) {
			return errors.New("PLATFORM_BACKUP_DIR and PLATFORM_BACKUP_KEY_FILE must both be configured as absolute paths")
		}
		if cfg.PlatformBackupInterval.Std() <= 0 || cfg.PlatformBackupRetention < 1 || cfg.PlatformBackupRetention > 3650 {
			return errors.New("platform backup interval must be positive and retention must be between 1 and 3650 backups")
		}
	}
	if cfg.PlatformRestoreDatabase != "" {
		if cfg.PlatformBackupDir == "" || !strings.HasPrefix(cfg.PlatformRestoreDatabase, "rivergate_restore_") || cfg.PlatformRestoreDatabase == cfg.Database.Name || !validDatabaseName(cfg.PlatformRestoreDatabase) {
			return errors.New("PLATFORM_RESTORE_DATABASE must be a separate database named rivergate_restore_*")
		}
	}
	if cfg.LogFormat != "json" && cfg.LogFormat != "text" {
		return errors.New("LOG_FORMAT must be json or text")
	}
	if _, err := parseLogLevel(cfg.LogLevel); err != nil {
		return err
	}
	return nil
}

func validDatabaseName(value string) bool {
	if value == "" || len(value) > 63 {
		return false
	}
	for i, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') || i == 0 && r >= '0' && r <= '9' {
			return false
		}
	}
	return true
}

func validateDashboardURL(cfg Config) error {
	if cfg.DashboardURL == "" {
		return nil
	}
	dashboard, err := url.Parse(cfg.DashboardURL)
	if err != nil || dashboard.Host == "" || dashboard.User != nil || dashboard.RawQuery != "" || dashboard.Fragment != "" ||
		(dashboard.Path != "" && dashboard.Path != "/") || !allowedOIDCScheme(dashboard, cfg.Environment) {
		return errors.New("DASHBOARD_URL must be an absolute HTTP(S) origin; HTTP is limited to loopback in development")
	}
	return nil
}

func validatePublicBaseURL(cfg Config) error {
	if cfg.PublicBaseURL == "" {
		if cfg.Environment == "production" {
			return errors.New("PUBLIC_BASE_URL is required in production for certificate revocation endpoints")
		}
		return nil
	}
	public, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || public.Host == "" || public.User != nil || public.RawQuery != "" || public.Fragment != "" ||
		(public.Path != "" && public.Path != "/") || !allowedOIDCScheme(public, cfg.Environment) {
		return errors.New("PUBLIC_BASE_URL must be an absolute HTTP(S) origin; HTTP is limited to loopback in development")
	}
	if cfg.Environment == "production" && public.Scheme != "https" {
		return errors.New("production requires HTTPS for PUBLIC_BASE_URL")
	}
	return nil
}

func validateWorkerHealthURL(cfg Config) error {
	if cfg.WorkerHealthURL == "" {
		return nil
	}
	u, err := url.Parse(cfg.WorkerHealthURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.Path != "/health/ready" {
		return errors.New("WORKER_HEALTH_URL must be an absolute health endpoint without credentials or query parameters")
	}
	if cfg.Environment == "production" && u.Scheme != "https" {
		return errors.New("production requires HTTPS for WORKER_HEALTH_URL")
	}
	return nil
}

func allowedOIDCScheme(value *url.URL, environment string) bool {
	if value.Scheme == "https" {
		return true
	}
	if environment != "development" && environment != "test" || value.Scheme != "http" {
		return false
	}
	return value.Hostname() == "localhost" || value.Hostname() == "127.0.0.1" || value.Hostname() == "::1"
}

func parseLogLevel(value string) (string, error) {
	switch strings.ToLower(value) {
	case "debug", "info", "warn", "error":
		return strings.ToLower(value), nil
	default:
		return "", errors.New("LOG_LEVEL must be debug, info, warn, or error")
	}
}
