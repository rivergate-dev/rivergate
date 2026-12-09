// Package authorization implements Rivergate's default-deny role/action rules.
package authorization

type Action string
type Role string
type ScopeType string

const (
	ReadMetadata       Action = "secret.metadata.read"
	ReadValue          Action = "secret.value.read"
	WriteSecret        Action = "secret.write"
	ManagePolicy       Action = "policy.manage"
	ReadAudit          Action = "audit.read"
	ManageKeys         Action = "key.manage"
	UseKeys            Action = "key.use"
	ManageCertificates Action = "certificate.manage"
	IssueCertificates  Action = "certificate.issue"
	ReadCertificates   Action = "certificate.read"
	ManageOrg          Action = "organization.manage"
	ManageIdentity     Action = "identity.manage"
	ReadObservability  Action = "observability.read"
)

const (
	Owner        Role = "owner"
	Admin        Role = "admin"
	Developer    Role = "developer"
	SecretReader Role = "secret_reader"
	Auditor      Role = "auditor"
	Operator     Role = "operator"
	// KeyUser is a scoped policy role for cryptographic operations only.
	KeyUser            Role = "key_user"
	CertificateManager Role = "certificate_manager"
	CertificateIssuer  Role = "certificate_issuer"
	CertificateReader  Role = "certificate_reader"
	// Machine is an organization-membership marker only. It intentionally grants
	// no action; machine principals need separate scoped policy bindings.
	Machine     Role = "machine"
	SystemAdmin Role = "system_admin"
)

const (
	Organization ScopeType = "organization"
	Project      ScopeType = "project"
	Environment  ScopeType = "environment"
	Secret       ScopeType = "secret"
)

// Allows is deliberately a closed, default-deny mapping. In particular,
// system administration does not grant secret-value access.
func Allows(role Role, action Action) bool {
	switch role {
	case Owner:
		return action == ReadMetadata || action == ReadValue || action == WriteSecret ||
			action == ManagePolicy || action == ReadAudit || action == ManageKeys || action == UseKeys || action == ManageOrg ||
			action == ManageCertificates || action == IssueCertificates || action == ReadCertificates || action == ReadObservability
	case Admin:
		return action == ReadMetadata || action == ReadValue || action == WriteSecret ||
			action == ManagePolicy || action == ReadAudit || action == ManageOrg ||
			action == ManageCertificates || action == IssueCertificates || action == ReadCertificates || action == ReadObservability
	case Developer:
		return action == ReadMetadata || action == WriteSecret
	case KeyUser:
		return action == UseKeys
	case CertificateManager:
		return action == ManageCertificates || action == IssueCertificates || action == ReadCertificates
	case CertificateIssuer:
		return action == IssueCertificates || action == ReadCertificates
	case CertificateReader:
		return action == ReadCertificates
	case SecretReader:
		return action == ReadMetadata || action == ReadValue
	case Auditor:
		return action == ReadMetadata || action == ReadAudit || action == ReadObservability
	case Operator:
		return action == ReadMetadata || action == ReadObservability
	case SystemAdmin:
		return action == ManageIdentity
	default:
		return false
	}
}

func ValidScope(scope ScopeType) bool {
	return scope == Organization || scope == Project || scope == Environment || scope == Secret
}
