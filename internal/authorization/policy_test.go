package authorization

import "testing"

func TestPolicyDefaultDenyAndPrivilegeSeparation(t *testing.T) {
	if Allows(Role("unknown"), ReadValue) || Allows(Developer, ReadValue) || Allows(SystemAdmin, ReadValue) ||
		Allows(Machine, ReadMetadata) || Allows(Machine, ReadValue) {
		t.Fatal("unknown, developer, and system administrator roles must not read secret values")
	}
	if !Allows(SecretReader, ReadValue) || !Allows(Owner, ManageKeys) || !Allows(SystemAdmin, ManageIdentity) {
		t.Fatal("expected explicit role permissions were denied")
	}
	if Allows(SystemAdmin, Action("unlisted.action")) {
		t.Fatal("unlisted actions must be denied")
	}
}
