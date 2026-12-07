// Package tenancy contains shared tenant identifiers and membership models.
package tenancy

import "time"

// ValidIdentifier reports whether a tenant-scoped resource ID is safe to use
// in Rivergate's API and database contracts.
func ValidIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 128 || !isAlphaNumeric(value[0]) {
		return false
	}
	for i := 1; i < len(value); i++ {
		c := value[i]
		if !isAlphaNumeric(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isAlphaNumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// PolicyBinding is an organization-scoped authorization binding.
type PolicyBinding struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	PrincipalID    string    `json:"principal_id"`
	ScopeType      string    `json:"scope_type"`
	ScopeID        string    `json:"scope_id"`
	Role           string    `json:"role"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}
