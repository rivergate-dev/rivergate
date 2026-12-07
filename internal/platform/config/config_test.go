package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setRequiredEnv(t *testing.T, passwordFile string) {
	t.Helper()
	t.Setenv("RIVERGATE_CONFIG_FILE", "")
	t.Setenv("RIVERGATE_ENV", "test")
	t.Setenv("HTTP_ADDR", ":8080")
	t.Setenv("WORKER_HEALTH_ADDR", ":8081")
	t.Setenv("DATABASE_HOST", "localhost")
	t.Setenv("DATABASE_PORT", "5432")
	t.Setenv("DATABASE_NAME", "rivergate_test")
	t.Setenv("DATABASE_USER", "rivergate_test")
	t.Setenv("DATABASE_PASSWORD_FILE", passwordFile)
	t.Setenv("DATABASE_SSLMODE", "disable")
	t.Setenv("REDIS_ADDR", "localhost:6379")
	t.Setenv("REDIS_PASSWORD_FILE", passwordFile)
	t.Setenv("REDIS_DB", "0")
	t.Setenv("REDIS_TLS", "false")
}

func TestLoadUsesProtectedPasswordFiles(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("unit-test-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Secret() != "unit-test-password" || cfg.Redis.Secret() != "unit-test-password" {
		t.Fatal("password files were not loaded")
	}
	if cfg.ReadHeaderTimeout.Std().String() != "5s" {
		t.Fatalf("unexpected default read-header timeout: %s", cfg.ReadHeaderTimeout.Std())
	}
}

func TestLoadNormalizesDynamicCredentialAllowedTargets(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("DYNAMIC_CREDENTIAL_ALLOWED_TARGETS", " DB.EXAMPLE.INVALID.:5432, 127.0.0.1:5432,db.example.invalid:5432 ")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.DynamicCredentialAllowedTargets) != 2 || cfg.DynamicCredentialAllowedTargets[0] != "db.example.invalid:5432" || cfg.DynamicCredentialAllowedTargets[1] != "127.0.0.1:5432" {
		t.Fatalf("unexpected normalized allowlist: %#v", cfg.DynamicCredentialAllowedTargets)
	}
}

func TestLoadRejectsWildcardDynamicCredentialAllowedTarget(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("DYNAMIC_CREDENTIAL_ALLOWED_TARGETS", "*.example.invalid:5432")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "exact host:port") {
		t.Fatalf("expected wildcard allowlist rejection, got %v", err)
	}
}

func TestLoadConfigFileAndEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "config.json")
	file := `{"environment":"development","http_addr":":9000","read_timeout":"12s","database":{"host":"db","name":"rg","user":"rg","password_file":"` + passwordFile + `","ssl_mode":"disable"},"redis":{"addr":"cache:6379","password_file":"` + passwordFile + `"}}`
	if err := os.WriteFile(configFile, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("RIVERGATE_CONFIG_FILE", configFile)
	t.Setenv("HTTP_ADDR", ":9100")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPAddr != ":9100" {
		t.Fatalf("environment should override file, got %q", cfg.HTTPAddr)
	}
	if cfg.Database.Host != "localhost" {
		t.Fatalf("environment should override file, got database host %q", cfg.Database.Host)
	}
	if cfg.ReadTimeout.Std().String() != "12s" {
		t.Fatalf("file timeout was not loaded: %s", cfg.ReadTimeout.Std())
	}
}

func TestLoadRejectsProductionWithoutVerifiedTLS(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("RIVERGATE_ENV", "production")
	t.Setenv("DASHBOARD_URL", "https://rivergate.example.com")
	t.Setenv("DATABASE_SSLMODE", "disable")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "production requires") {
		t.Fatalf("expected production TLS validation error, got %v", err)
	}
}

func TestLoadRejectsBroadSecretFilePermissionsInProduction(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("RIVERGATE_ENV", "production")
	t.Setenv("DATABASE_SSLMODE", "verify-full")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "permissions are too broad") {
		t.Fatalf("expected secret-file permissions error, got %v", err)
	}
}

func TestLoadRejectsUnknownConfigFields(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configFile, []byte(`{"unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RIVERGATE_CONFIG_FILE", configFile)
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown-field error, got %v", err)
	}
}

func TestLoadRejectsLegacyStartupOIDCConfiguration(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "config.json")
	file := `{"oidc":{"issuer":"https://issuer.example.com","client_id":"rivergate","client_secret_file":"/tmp/secret","redirect_url":"https://rivergate.example.com/auth/oidc/callback"}}`
	if err := os.WriteFile(configFile, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("RIVERGATE_CONFIG_FILE", configFile)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected startup OIDC settings to be rejected, got %v", err)
	}
}

func TestLoadRejectsInvalidObservabilityAddresses(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("METRICS_ADDR", "invalid-address")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "METRICS_ADDR") {
		t.Fatalf("expected invalid metrics address rejection, got %v", err)
	}
}

func TestLoadRequiresHTTPSForProductionWorkerHealthURL(t *testing.T) {
	dir := t.TempDir()
	passwordFile := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setRequiredEnv(t, passwordFile)
	t.Setenv("RIVERGATE_ENV", "production")
	t.Setenv("DASHBOARD_URL", "https://rivergate.example.com")
	t.Setenv("DATABASE_SSLMODE", "verify-full")
	t.Setenv("WORKER_HEALTH_URL", "http://worker.internal/health/ready")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "HTTPS for WORKER_HEALTH_URL") {
		t.Fatalf("expected insecure worker health URL rejection, got %v", err)
	}
}
