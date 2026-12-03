package migrations

import "testing"

func TestEmbeddedMigrationsAreOrderedAndChecksummed(t *testing.T) {
	migrations, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) == 0 {
		t.Fatal("expected at least one embedded migration")
	}
	for i, migration := range migrations {
		if migration.Version <= 0 || migration.Checksum == "" || len(migration.Contents) == 0 {
			t.Fatalf("migration %q is incomplete", migration.Name)
		}
		if i > 0 && migrations[i-1].Version >= migration.Version {
			t.Fatalf("migrations are not strictly ordered: %d before %d", migrations[i-1].Version, migration.Version)
		}
	}
}
