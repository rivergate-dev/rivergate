package postgres

import "testing"

func TestNewRejectsInvalidConfigurationWithoutEchoingDSN(t *testing.T) {
	_, err := New(Config{DSN: "not a PostgreSQL DSN"})
	if err == nil {
		t.Fatal("expected invalid provider DSN to be rejected")
	}
	if got := err.Error(); got == "" || got == "not a PostgreSQL DSN" {
		t.Fatalf("provider error leaked or omitted configuration details: %q", got)
	}
}

func TestRoleNameUsesOpaqueLeaseIdentifier(t *testing.T) {
	if got := roleName("0123456789abcdef0123456789abcdef"); got != "rg_0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected generated role name %q", got)
	}
	for _, invalid := range []string{"", "../role", "0123456789ABCDEF0123456789ABCDEF", "0123456789abcdef"} {
		if validLeaseID(invalid) {
			t.Fatalf("accepted invalid lease ID %q", invalid)
		}
	}
}

func TestNewParsesTargetWithoutReturningDSN(t *testing.T) {
	provider, err := New(Config{DSN: "postgres://operator:secret@db.example.invalid:5432/apps?sslmode=verify-full",
		AllowedTargets: []string{"db.example.invalid:5432"}})
	if err != nil {
		t.Fatalf("parse provider target: %v", err)
	}
	if got := provider.Target(); got.Host != "db.example.invalid" || got.Port != 5432 || got.Database != "apps" {
		t.Fatalf("unexpected provider target: %#v", got)
	}
	if got := provider.Target().String(); got == "" || got == "postgres://operator:secret@db.example.invalid:5432/apps?sslmode=verify-full" {
		t.Fatalf("provider target exposed the DSN: %q", got)
	}
}

func TestNewRequiresExactAllowedHost(t *testing.T) {
	for _, config := range []Config{
		{DSN: "postgres://operator:secret@db.example.invalid:5432/apps?sslmode=verify-full"},
		{DSN: "postgres://operator:secret@db.example.invalid:5432/apps?sslmode=verify-full", AllowedTargets: []string{"example.invalid:5432"}},
	} {
		if _, err := New(config); err == nil {
			t.Fatal("accepted a PostgreSQL target absent from the exact host allowlist")
		}
	}
}

func TestNewAllowsConfiguredComposeHostOnlyInDevelopment(t *testing.T) {
	dsn := "postgres://operator:secret@postgres:5432/apps?sslmode=disable"
	if _, err := New(Config{DSN: dsn, AllowInsecureDevelopment: true, AllowedTargets: []string{"postgres:5432"}}); err != nil {
		t.Fatalf("accept configured local Compose target: %v", err)
	}
	if _, err := New(Config{DSN: dsn, AllowedTargets: []string{"postgres:5432"}}); err == nil {
		t.Fatal("accepted a target without verified TLS outside development")
	}
	if _, err := New(Config{DSN: "postgres://operator:secret@postgres:5433/apps?sslmode=disable",
		AllowInsecureDevelopment: true, AllowedTargets: []string{"postgres:5432"}}); err == nil {
		t.Fatal("accepted a port absent from the exact target allowlist")
	}
}
