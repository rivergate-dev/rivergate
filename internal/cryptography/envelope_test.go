package cryptography

import (
	"bytes"
	"testing"
)

func testResourceContext() ResourceContext {
	return ResourceContext{
		OrganizationID: "org-a",
		ProjectID:      "project-a",
		EnvironmentID:  "environment-a",
		SecretID:       "secret-a",
		VersionID:      "version-1",
		FormatVersion:  EnvelopeFormatVersion,
	}
}

func TestEnvelopeRoundTripAndFreshDEKPerCall(t *testing.T) {
	projectKey := bytes.Repeat([]byte{0x42}, AES256KeySize)
	resource := testResourceContext()
	first, err := Encrypt([]byte("secret-value"), resource, projectKey, "project-key-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encrypt([]byte("secret-value"), resource, projectKey, "project-key-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if first.DEKID == second.DEKID || bytes.Equal(first.Nonce, second.Nonce) || bytes.Equal(first.WrappedDEK, second.WrappedDEK) {
		t.Fatal("independent encryptions reused a DEK identifier, nonce, or wrapped DEK")
	}
	plaintext, err := Decrypt(first, resource, projectKey, "project-key-a", 1)
	if err != nil {
		t.Fatalf("Decrypt returned error: %v", err)
	}
	if !bytes.Equal(plaintext, []byte("secret-value")) {
		t.Fatalf("Decrypt returned %q", plaintext)
	}
}

func TestEnvelopeRejectsAADAndCiphertextTampering(t *testing.T) {
	projectKey := bytes.Repeat([]byte{0x24}, AES256KeySize)
	resource := testResourceContext()
	envelope, err := Encrypt([]byte("secret-value"), resource, projectKey, "project-key-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	wrongResource := resource
	wrongResource.OrganizationID = "org-b"
	if plaintext, err := Decrypt(envelope, wrongResource, projectKey, "project-key-a", 1); err == nil || plaintext != nil {
		t.Fatal("Decrypt accepted an envelope under a different organization")
	}

	tampered := envelope
	tampered.Ciphertext = append([]byte(nil), envelope.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xff
	if plaintext, err := Decrypt(tampered, resource, projectKey, "project-key-a", 1); err == nil || plaintext != nil {
		t.Fatal("Decrypt accepted tampered ciphertext")
	}

	tampered = envelope
	tampered.WrappedDEK = append([]byte(nil), envelope.WrappedDEK...)
	tampered.WrappedDEK[len(tampered.WrappedDEK)-1] ^= 0xff
	if plaintext, err := Decrypt(tampered, resource, projectKey, "project-key-a", 1); err == nil || plaintext != nil {
		t.Fatal("Decrypt accepted a tampered wrapped DEK")
	}
}

func TestKeyWrapBindsScopeAndParentVersion(t *testing.T) {
	parent := bytes.Repeat([]byte{0x93}, AES256KeySize)
	child := bytes.Repeat([]byte{0x18}, AES256KeySize)
	context := KeyWrapContext{
		OrganizationID:   "org-a",
		ProjectID:        "project-a",
		ParentKeyID:      "project-key-a",
		ParentKeyVersion: 3,
		ChildKeyID:       "dek-a",
		ChildKeyVersion:  1,
		Purpose:          "secret-version-dek",
	}
	wrapped, err := WrapKey(parent, child, context)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := UnwrapKey(parent, wrapped, context)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unwrapped, child) {
		t.Fatal("unwrapped child key does not match")
	}
	wrongContext := context
	wrongContext.ParentKeyVersion++
	if got, err := UnwrapKey(parent, wrapped, wrongContext); err == nil || got != nil {
		t.Fatal("unwrap accepted an incorrect parent key version")
	}
}

func TestCanonicalAADUsesLengthPrefixes(t *testing.T) {
	one := testResourceContext()
	two := one
	one.OrganizationID, one.ProjectID = "ab", "c"
	two.OrganizationID, two.ProjectID = "a", "bc"
	aadOne, err := CanonicalAAD(one)
	if err != nil {
		t.Fatal(err)
	}
	aadTwo, err := CanonicalAAD(two)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(aadOne, aadTwo) {
		t.Fatal("canonical AAD is ambiguous across field boundaries")
	}
}

func TestEnvelopeRejectsOversizedPlaintextAndWrongProjectKey(t *testing.T) {
	projectKey := bytes.Repeat([]byte{0x73}, AES256KeySize)
	if _, err := Encrypt(make([]byte, MaxPlaintextSize+1), testResourceContext(), projectKey, "project-key-a", 1); err == nil {
		t.Fatal("Encrypt accepted oversized plaintext")
	}
	envelope, err := Encrypt([]byte("secret"), testResourceContext(), projectKey, "project-key-a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := Decrypt(envelope, testResourceContext(), projectKey, "project-key-b", 1); err == nil || plaintext != nil {
		t.Fatal("Decrypt accepted a mismatched project key ID")
	}
}
