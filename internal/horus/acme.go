package horus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/rivergate-dev/rivergate/internal/anubis/signing"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"golang.org/x/crypto/acme"
)

const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type ACMEAccountInput struct {
	DirectoryURL string `json:"directory_url"`
	ContactEmail string `json:"contact_email"`
	AgreeToTerms bool   `json:"agree_to_terms"`
}

type ACMEAccount struct {
	ID           string    `json:"id"`
	DirectoryURL string    `json:"directory_url"`
	AccountURL   string    `json:"account_url"`
	Contact      []string  `json:"contact"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
}

type CloudflareProviderInput struct {
	Name          string `json:"name"`
	EnvironmentID string `json:"environment_id"`
	SecretID      string `json:"secret_id"`
	ZoneID        string `json:"zone_id"`
	ZoneName      string `json:"zone_name"`
}

type DNSProvider struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	ZoneName  string    `json:"zone_name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type acmeKeySigner struct {
	service *Service
	ctx     context.Context
	org     string
	project string
	ref     signing.KeyReference
	actor   Actor
	public  crypto.PublicKey
}

func (s *acmeKeySigner) Public() crypto.PublicKey { return s.public }
func (s *acmeKeySigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.service.signer.SignACMEAccountRequest(s.ctx, s.org, s.project, s.ref, digest, opts, signerActor(s.actor))
}

func (s *Service) CreateACMEAccount(ctx context.Context, org, project string, input ACMEAccountInput, actor Actor) (result ACMEAccount, resultErr error) {
	if !validACMEDirectory(input.DirectoryURL) || !input.AgreeToTerms {
		return ACMEAccount{}, ErrInvalid
	}
	contact, err := mail.ParseAddress(input.ContactEmail)
	if err != nil || contact.Address != input.ContactEmail || len(input.ContactEmail) > 320 {
		return ACMEAccount{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return ACMEAccount{}, err
	} else if !allowed {
		return ACMEAccount{}, ErrForbidden
	}
	defer func() {
		if resultErr != nil && s.appendFailureEvent(org, actor, "horus.acme.account.create", "acme-account") != nil {
			resultErr = ErrUnavailable
		}
	}()
	ref, public, err := s.signer.CreateACMEAccountKey(ctx, org, project, signerActor(actor))
	if err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	keyPersisted := false
	defer func() {
		if !keyPersisted {
			_ = s.signer.SetKeyStatus(context.Background(), org, project, ref, "destroyed", signerActor(actor))
		}
	}()
	key := &acmeKeySigner{service: s, ctx: ctx, org: org, project: project, ref: ref, actor: actor, public: public}
	httpClient := safeACMEHTTPClient(input.DirectoryURL)
	client := &acme.Client{Key: key, DirectoryURL: input.DirectoryURL, HTTPClient: httpClient, UserAgent: "Rivergate-HORUS/1"}
	account, err := client.Register(ctx, &acme.Account{Contact: []string{"mailto:" + contact.Address}}, func(string) bool { return input.AgreeToTerms })
	if err != nil || account == nil || account.URI == "" {
		return ACMEAccount{}, ErrUnavailable
	}
	if err := validateACMEAccountURL(input.DirectoryURL, account.URI); err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	id, err := randomID()
	if err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	contacts, _ := json.Marshal(account.Contact)
	var created time.Time
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO horus_acme_accounts(account_id,organization_id,project_id,directory_url,key_id,key_version,account_url,contact,created_by)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at`, id, org, project, input.DirectoryURL, ref.ID, ref.Version, account.URI, contacts, actor.PrincipalID).Scan(&created)
	if err != nil {
		return ACMEAccount{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.acme.account.create", ResourceType: "acme-account", ResourceID: id, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ACMEAccount{}, ErrUnavailable
	}
	keyPersisted = true
	return ACMEAccount{ID: id, DirectoryURL: input.DirectoryURL, AccountURL: account.URI, Contact: account.Contact, Status: "active", CreatedAt: created}, nil
}

func (s *Service) ConfigureCloudflareDNS(ctx context.Context, org, project string, input CloudflareProviderInput, actor Actor) (result DNSProvider, resultErr error) {
	if !namePattern.MatchString(input.Name) || input.EnvironmentID == "" || input.SecretID == "" || input.ZoneID == "" || len(input.ZoneID) > 128 || !validDNSSuffix(input.ZoneName) {
		return DNSProvider{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return DNSProvider{}, err
	} else if !allowed {
		return DNSProvider{}, ErrForbidden
	}
	defer func() {
		if resultErr != nil && s.appendFailureEvent(org, actor, "horus.dns_provider.create", "dns-provider") != nil {
			resultErr = ErrUnavailable
		}
	}()
	secret, err := s.secretReader.GetSecretMetadata(ctx, actor.PrincipalID, org, project, input.EnvironmentID, input.SecretID, actor.RequestID)
	if err != nil || secret.Type != "api_key" && secret.Type != "password" {
		return DNSProvider{}, ErrInvalid
	}
	id, err := randomID()
	if err != nil {
		return DNSProvider{}, ErrUnavailable
	}
	var created time.Time
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return DNSProvider{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO horus_dns_providers(provider_id,organization_id,project_id,environment_id,secret_id,provider_type,zone_id,zone_name,name,created_by)
		VALUES($1,$2,$3,$4,$5,'cloudflare',$6,$7,$8,$9) RETURNING created_at`, id, org, project, input.EnvironmentID, input.SecretID, input.ZoneID, strings.ToLower(strings.TrimSuffix(input.ZoneName, ".")), input.Name, actor.PrincipalID).Scan(&created)
	if err != nil {
		return DNSProvider{}, ErrConflict
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: org, ActorType: actor.IdentityType, ActorID: actor.PrincipalID, Action: "horus.dns_provider.create", ResourceType: "dns-provider", ResourceID: id, Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return DNSProvider{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return DNSProvider{}, ErrUnavailable
	}
	return DNSProvider{ID: id, Name: input.Name, Type: "cloudflare", ZoneName: input.ZoneName, Status: "active", CreatedAt: created}, nil
}

func (s *Service) ListACMEAccounts(ctx context.Context, org, project, principal string) ([]ACMEAccount, error) {
	if allowed, err := s.authorize(ctx, principal, org, project, authorization.ReadCertificates); err != nil {
		return nil, err
	} else if !allowed {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT account_id,directory_url,account_url,contact,status,created_at FROM horus_acme_accounts WHERE organization_id=$1 AND project_id=$2 ORDER BY created_at DESC`, org, project)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]ACMEAccount, 0)
	for rows.Next() {
		var item ACMEAccount
		var contacts []byte
		if err := rows.Scan(&item.ID, &item.DirectoryURL, &item.AccountURL, &contacts, &item.Status, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		_ = json.Unmarshal(contacts, &item.Contact)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Service) ListDNSProviders(ctx context.Context, org, project, principal string) ([]DNSProvider, error) {
	if allowed, err := s.authorize(ctx, principal, org, project, authorization.ReadCertificates); err != nil {
		return nil, err
	} else if !allowed {
		return nil, ErrForbidden
	}
	rows, err := s.pool.Query(ctx, `SELECT provider_id,name,provider_type,zone_name,status,created_at FROM horus_dns_providers WHERE organization_id=$1 AND project_id=$2 ORDER BY created_at DESC`, org, project)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]DNSProvider, 0)
	for rows.Next() {
		var item DNSProvider
		if err := rows.Scan(&item.ID, &item.Name, &item.Type, &item.ZoneName, &item.Status, &item.CreatedAt); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) IssueACMECertificate(ctx context.Context, org, project, accountID, providerID string, input IssueInput, actor Actor) (Certificate, error) {
	return s.issueACMECertificate(ctx, org, project, accountID, providerID, input, actor, "")
}

func (s *Service) RenewACMECertificate(ctx context.Context, org, project, accountID, providerID, certificateID string, input IssueInput, actor Actor) (result Certificate, resultErr error) {
	old, err := s.loadCertificate(ctx, org, project, certificateID)
	if err != nil {
		return Certificate{}, ErrNotFound
	}
	if old.Status != "active" || time.Now().After(old.NotAfter) || old.Purpose != "server_auth" {
		return Certificate{}, ErrConflict
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.IssueCertificates); err != nil {
		return Certificate{}, err
	} else if !allowed {
		return Certificate{}, ErrForbidden
	}
	preflight := true
	defer func() {
		if preflight && resultErr != nil && s.appendFailureEvent(org, actor, "horus.acme.certificate.renew", "certificate") != nil {
			resultErr = ErrUnavailable
		}
	}()
	if actor.PrincipalID != old.OwnerPrincipal {
		manager, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates)
		if err != nil {
			return Certificate{}, err
		}
		if !manager {
			return Certificate{}, ErrForbidden
		}
	}
	var oldAccountID string
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(acme_account_id,'') FROM horus_certificates WHERE certificate_id=$1 AND organization_id=$2 AND project_id=$3`, certificateID, org, project).Scan(&oldAccountID); err != nil || oldAccountID != accountID {
		return Certificate{}, ErrConflict
	}
	input.Purpose = "server_auth"
	preflight = false
	return s.issueACMECertificate(ctx, org, project, accountID, providerID, input, actor, certificateID)
}

func (s *Service) issueACMECertificate(ctx context.Context, org, project, accountID, providerID string, input IssueInput, actor Actor, supersedes string) (result Certificate, resultErr error) {
	if !caIDPattern.MatchString(accountID) || !caIDPattern.MatchString(providerID) || len(input.CSRPEM) > 96*1024 {
		return Certificate{}, ErrInvalid
	}
	if input.Purpose != "server_auth" {
		return Certificate{}, ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.IssueCertificates); err != nil {
		return Certificate{}, err
	} else if !allowed {
		return Certificate{}, ErrForbidden
	}
	action := "horus.acme.certificate.issue"
	if supersedes != "" {
		action = "horus.acme.certificate.renew"
	}
	defer func() {
		if resultErr != nil && s.appendFailureEvent(org, actor, action, "certificate") != nil {
			resultErr = ErrUnavailable
		}
	}()
	var accountURL, directory, keyID string
	var keyVersion uint32
	if err := s.pool.QueryRow(ctx, `SELECT account_url,directory_url,key_id,key_version FROM horus_acme_accounts WHERE account_id=$1 AND organization_id=$2 AND project_id=$3 AND status='active'`, accountID, org, project).Scan(&accountURL, &directory, &keyID, &keyVersion); err != nil {
		return Certificate{}, ErrNotFound
	}
	var environmentID, secretID, zoneID, zoneName string
	if err := s.pool.QueryRow(ctx, `SELECT environment_id,secret_id,zone_id,zone_name FROM horus_dns_providers WHERE provider_id=$1 AND organization_id=$2 AND project_id=$3 AND provider_type='cloudflare' AND status='active'`, providerID, org, project).Scan(&environmentID, &secretID, &zoneID, &zoneName); err != nil {
		return Certificate{}, ErrNotFound
	}
	csrDER, err := decodeCSRPEM(input.CSRPEM)
	if err != nil {
		return Certificate{}, ErrInvalid
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) == 0 || len(csr.DNSNames) > 100 || len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 || len(csr.URIs) > 0 {
		return Certificate{}, ErrInvalid
	}
	for _, domain := range csr.DNSNames {
		baseDomain := strings.TrimPrefix(strings.ToLower(domain), "*.")
		if !validDNSSuffix(baseDomain) || strings.Contains(baseDomain, "*") || !domainWithinZone(baseDomain, zoneName) {
			return Certificate{}, ErrInvalid
		}
	}
	secret, err := s.secretReader.GetSecretMetadata(ctx, actor.PrincipalID, org, project, environmentID, secretID, actor.RequestID)
	if err != nil {
		return Certificate{}, ErrForbidden
	}
	tokenBytes, err := s.secretReader.ReadVersionBytes(ctx, actor.PrincipalID, org, project, environmentID, secretID, secret.Version, actor.RequestID)
	if err != nil {
		return Certificate{}, ErrForbidden
	}
	defer clear(tokenBytes)
	token := bytes.TrimSpace(tokenBytes)
	if len(token) == 0 || len(token) > 4096 {
		return Certificate{}, ErrUnavailable
	}
	keyRef := signing.KeyReference{ID: keyID, Version: keyVersion}
	public, err := s.signer.ACMEAccountPublicKey(ctx, org, project, keyRef)
	if err != nil {
		return Certificate{}, ErrUnavailable
	}
	protected := &acmeKeySigner{service: s, ctx: ctx, org: org, project: project, ref: keyRef, actor: actor, public: public}
	client := &acme.Client{Key: protected, KID: acme.KeyID(accountURL), DirectoryURL: directory, HTTPClient: safeACMEHTTPClient(directory), UserAgent: "Rivergate-HORUS/1"}
	ids := acme.DomainIDs(csr.DNSNames...)
	order, err := client.AuthorizeOrder(ctx, ids)
	if err != nil || order == nil {
		return Certificate{}, ErrUnavailable
	}
	type dnsRecord struct{ name, id string }
	records := make([]dnsRecord, 0, len(order.AuthzURLs))
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for _, record := range records {
			if err := cloudflareDeleteTXT(cleanupCtx, token, zoneID, record.id); err != nil {
				_ = s.appendFailureEvent(org, actor, "horus.dns_provider.challenge_cleanup", "dns-provider")
			}
		}
	}()
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return Certificate{}, ErrUnavailable
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if authz.Identifier.Type != "dns" || !domainWithinZone(authz.Identifier.Value, zoneName) {
			return Certificate{}, ErrInvalid
		}
		var challenge *acme.Challenge
		for _, candidate := range authz.Challenges {
			if candidate.Type == "dns-01" {
				challenge = candidate
				break
			}
		}
		if challenge == nil {
			return Certificate{}, ErrUnavailable
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return Certificate{}, ErrUnavailable
		}
		recordName := "_acme-challenge." + strings.TrimSuffix(authz.Identifier.Value, ".")
		recordID, err := cloudflareCreateTXT(ctx, token, zoneID, recordName, value)
		if err != nil {
			_ = s.appendFailureEvent(org, actor, "horus.dns_provider.challenge", "dns-provider")
			return Certificate{}, ErrUnavailable
		}
		records = append(records, dnsRecord{name: recordName, id: recordID})
		if err := waitForTXT(ctx, recordName, value, 2*time.Minute); err != nil {
			_ = s.appendFailureEvent(org, actor, "horus.dns_provider.propagation", "dns-provider")
			return Certificate{}, ErrUnavailable
		}
		if _, err := client.Accept(ctx, challenge); err != nil {
			return Certificate{}, ErrUnavailable
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return Certificate{}, ErrUnavailable
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil || order.Status != acme.StatusReady {
		return Certificate{}, ErrUnavailable
	}
	chain, certificateURL, err := client.CreateCertFromOrder(ctx, order, csrDER, true)
	if err != nil || len(chain) == 0 || len(chain) > 5 {
		return Certificate{}, ErrUnavailable
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || !sameStringSet(leaf.DNSNames, csr.DNSNames) || !leaf.NotAfter.After(time.Now()) || !containsEKU(leaf, x509.ExtKeyUsageServerAuth) {
		return Certificate{}, ErrUnavailable
	}
	rootCA := (*x509.Certificate)(nil)
	for i := len(chain) - 1; i >= 1; i-- {
		candidate, parseErr := x509.ParseCertificate(chain[i])
		if parseErr == nil && candidate.IsCA {
			rootCA = candidate
			break
		}
	}
	if rootCA == nil {
		return Certificate{}, ErrUnavailable
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCA)
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		if cert, parseErr := x509.ParseCertificate(der); parseErr == nil {
			if !bytes.Equal(cert.Raw, rootCA.Raw) {
				intermediates.AddCert(cert)
			}
		}
	}
	for _, dns := range leaf.DNSNames {
		verifyName := dns
		if strings.HasPrefix(verifyName, "*.") {
			verifyName = "horus-wildcard-probe." + strings.TrimPrefix(verifyName, "*.")
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: verifyName, Roots: roots, Intermediates: intermediates}); err != nil {
			return Certificate{}, ErrUnavailable
		}
	}
	ca, err := s.getOrCreateACMECA(ctx, org, project, accountID, rootCA.Raw, actor)
	if err != nil {
		return Certificate{}, err
	}
	return s.persistCertificate(ctx, ca, leaf, chain[0], chain, input.Purpose, actor, supersedes, "acme", accountID, certificateURL)
}

func (s *Service) getOrCreateACMECA(ctx context.Context, org, project, accountID string, certificateDER []byte, actor Actor) (caRecord, error) {
	name := "acme-" + accountID
	caID, err := randomID()
	if err != nil {
		return caRecord{}, ErrUnavailable
	}
	var returnedID string
	var created time.Time
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return caRecord{}, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO horus_certificate_authorities(ca_id,organization_id,project_id,name,ca_type,certificate_der,signing_policy,path_length,created_by)
		VALUES($1,$2,$3,$4,'external',$5,'{}'::jsonb,NULL,$6) ON CONFLICT(organization_id,project_id,name) DO UPDATE SET certificate_der=EXCLUDED.certificate_der,updated_at=now()
		WHERE horus_certificate_authorities.ca_type='external'
		RETURNING ca_id,created_at`, caID, org, project, name, certificateDER, actor.PrincipalID).Scan(&returnedID, &created)
	if err != nil {
		return caRecord{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return caRecord{}, ErrUnavailable
	}
	return s.loadCA(ctx, org, project, returnedID)
}

func (s *Service) RevokeACMECertificate(ctx context.Context, org, project, certificateID string, reason int, actor Actor) error {
	if reason < 0 || reason > 10 || reason == 7 {
		return ErrInvalid
	}
	if allowed, err := s.authorize(ctx, actor.PrincipalID, org, project, authorization.ManageCertificates); err != nil {
		return err
	} else if !allowed {
		return ErrForbidden
	}
	var accountID string
	var certDER []byte
	var status string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(acme_account_id,''),certificate_der,status FROM horus_certificates WHERE certificate_id=$1 AND organization_id=$2 AND project_id=$3`, certificateID, org, project).Scan(&accountID, &certDER, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return ErrUnavailable
	}
	if accountID == "" {
		return ErrConflict
	}
	if status == "revoked" {
		return ErrConflict
	}
	var accountURL, directory, keyID string
	var keyVersion uint32
	if err := s.pool.QueryRow(ctx, `SELECT account_url,directory_url,key_id,key_version FROM horus_acme_accounts WHERE account_id=$1 AND organization_id=$2 AND project_id=$3 AND status='active'`, accountID, org, project).Scan(&accountURL, &directory, &keyID, &keyVersion); err != nil {
		return ErrUnavailable
	}
	ref := signing.KeyReference{ID: keyID, Version: keyVersion}
	public, err := s.signer.ACMEAccountPublicKey(ctx, org, project, ref)
	if err != nil {
		return ErrUnavailable
	}
	client := &acme.Client{Key: &acmeKeySigner{service: s, ctx: ctx, org: org, project: project, ref: ref, actor: actor, public: public}, KID: acme.KeyID(accountURL), DirectoryURL: directory, HTTPClient: safeACMEHTTPClient(directory)}
	if err := client.RevokeCert(ctx, nil, certDER, acme.CRLReasonCode(reason)); err != nil {
		return ErrUnavailable
	}
	return s.revokeRecord(ctx, org, project, certificateID, reason, actor)
}

func validACMEDirectory(value string) bool {
	return value == LetsEncryptProduction || value == LetsEncryptStaging
}
func domainWithinZone(name, zone string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	return name == zone || strings.HasSuffix(name, "."+zone)
}
func containsEKU(cert *x509.Certificate, wanted x509.ExtKeyUsage) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == wanted || eku == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}
func validateACMEAccountURL(directory, account string) error {
	d, err1 := url.Parse(directory)
	a, err2 := url.Parse(account)
	if err1 != nil || err2 != nil || a.Scheme != "https" || a.Host != d.Host {
		return errors.New("ACME account URL origin is invalid")
	}
	return nil
}
func safeACMEHTTPClient(directory string) *http.Client {
	parsed, _ := url.Parse(directory)
	host := ""
	if parsed != nil {
		host = parsed.Hostname()
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return &http.Client{Timeout: 2 * time.Minute, Transport: acmeHostTransport{host: host, next: transport},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

type acmeHostTransport struct {
	host string
	next http.RoundTripper
}

func (t acmeHostTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL == nil || request.URL.Scheme != "https" || request.URL.User != nil ||
		!strings.EqualFold(request.URL.Hostname(), t.host) || request.URL.Port() != "" && request.URL.Port() != "443" || t.host == "" {
		return nil, errors.New("ACME request target is outside the configured directory origin")
	}
	return t.next.RoundTrip(request)
}
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	values := make(map[string]int, len(a))
	for _, v := range a {
		values[strings.ToLower(v)]++
	}
	for _, v := range b {
		values[strings.ToLower(v)]--
	}
	for _, count := range values {
		if count != 0 {
			return false
		}
	}
	return true
}

func cloudflareCreateTXT(ctx context.Context, token []byte, zone, name, value string) (string, error) {
	body, _ := json.Marshal(map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 120})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cloudflare.com/client/v4/zones/"+url.PathEscape(zone)+"/dns_records", strings.NewReader(string(body)))
	clear(body)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	request.Header.Set("Content-Type", "application/json")
	response, err := safeDNSHTTPClient().Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	defer clear(data)
	if err != nil {
		return "", err
	}
	var envelope struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.Unmarshal(data, &envelope) != nil || !envelope.Success || envelope.Result.ID == "" {
		return "", errors.New("Cloudflare DNS update failed")
	}
	return envelope.Result.ID, nil
}
func cloudflareDeleteTXT(ctx context.Context, token []byte, zone, record string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://api.cloudflare.com/client/v4/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(record), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	response, err := safeDNSHTTPClient().Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 8192))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("Cloudflare DNS cleanup failed")
	}
	return nil
}
func safeDNSHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}
func waitForTXT(ctx context.Context, name, want string, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	resolver := net.DefaultResolver
	for {
		values, err := resolver.LookupTXT(ctx, name)
		if err == nil {
			for _, value := range values {
				if value == want {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("DNS challenge record did not propagate before timeout")
		case <-ticker.C:
		}
	}
}
