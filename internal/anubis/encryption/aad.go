package cryptography

import (
	"bytes"
	"encoding/binary"
	"errors"
	"regexp"
)

const (
	EnvelopeFormatVersion uint16 = 1
	AADSchemaVersion      uint16 = 1
)

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,254}$`)

// ResourceContext is constructed from trusted persisted identifiers, never request text.
type ResourceContext struct {
	OrganizationID string
	ProjectID      string
	EnvironmentID  string
	SecretID       string
	VersionID      string
	FormatVersion  uint16
}

// CanonicalAAD is an unambiguous, versioned binary binding for one secret version.
func CanonicalAAD(c ResourceContext) ([]byte, error) {
	if !validID(c.OrganizationID) || !validID(c.ProjectID) || !validID(c.EnvironmentID) || !validID(c.SecretID) || !validID(c.VersionID) || c.FormatVersion == 0 {
		return nil, errors.New("invalid secret associated-data context")
	}
	var b bytes.Buffer
	b.WriteString("RIVERGATE-SECRET-AAD\x00")
	_ = binary.Write(&b, binary.BigEndian, AADSchemaVersion)
	_ = binary.Write(&b, binary.BigEndian, c.FormatVersion)
	for _, value := range []string{c.OrganizationID, c.ProjectID, c.EnvironmentID, c.SecretID, c.VersionID} {
		if err := writeCanonicalString(&b, value); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

// KeyWrapContext binds a wrapped child key to its parent, scope, version, and purpose.
type KeyWrapContext struct {
	OrganizationID   string
	ProjectID        string
	ParentKeyID      string
	ParentKeyVersion uint32
	ChildKeyID       string
	ChildKeyVersion  uint32
	Purpose          string
}

func canonicalKeyWrapAAD(c KeyWrapContext) ([]byte, error) {
	if !validID(c.OrganizationID) || (c.ProjectID != "" && !validID(c.ProjectID)) || !validID(c.ParentKeyID) || !validID(c.ChildKeyID) || !validID(c.Purpose) || c.ParentKeyVersion == 0 || c.ChildKeyVersion == 0 {
		return nil, errors.New("invalid key wrapping context")
	}
	var b bytes.Buffer
	b.WriteString("RIVERGATE-KEY-WRAP-AAD\x00")
	_ = binary.Write(&b, binary.BigEndian, uint16(1))
	for _, value := range []string{c.OrganizationID, c.ProjectID, c.ParentKeyID, c.ChildKeyID, c.Purpose} {
		if err := writeCanonicalString(&b, value); err != nil {
			return nil, err
		}
	}
	_ = binary.Write(&b, binary.BigEndian, c.ParentKeyVersion)
	_ = binary.Write(&b, binary.BigEndian, c.ChildKeyVersion)
	return b.Bytes(), nil
}

// KeyWrapAAD returns the canonical authenticated data used to bind wrapped
// child keys to their hierarchy. External KMS adapters pass these exact bytes
// as provider-side authenticated context.
func KeyWrapAAD(c KeyWrapContext) ([]byte, error) { return canonicalKeyWrapAAD(c) }

func writeCanonicalString(b *bytes.Buffer, value string) error {
	if len(value) > 65535 {
		return errors.New("canonical field exceeds size limit")
	}
	_ = binary.Write(b, binary.BigEndian, uint16(len(value)))
	b.WriteString(value)
	return nil
}

func validID(value string) bool { return safeID.MatchString(value) }
