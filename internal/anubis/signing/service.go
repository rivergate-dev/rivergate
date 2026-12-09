// Package signing owns protected asymmetric signing keys. Callers receive
// opaque references and signed public objects; private key bytes never leave
// this package.
package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rivergate-dev/rivergate/internal/anubis/encryption"
	keymanagement "github.com/rivergate-dev/rivergate/internal/anubis/kms"
	"github.com/rivergate-dev/rivergate/internal/platform/audit"
	identity "github.com/rivergate-dev/rivergate/internal/platform/auth"
	"github.com/rivergate-dev/rivergate/internal/platform/authorization"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"golang.org/x/crypto/ocsp"
)

type KeyReference struct {
	ID      string `json:"id"`
	Version uint32 `json:"version"`
}

type Actor struct {
	Type      string
	ID        string
	RequestID string
}

type Service struct {
	pool       *pgxpool.Pool
	keys       *keymanagement.Service
	audit      *audit.PostgresStore
	identities *identity.Store
}

func NewService(pool *pgxpool.Pool, keys *keymanagement.Service, auditStore *audit.PostgresStore, identities *identity.Store) (*Service, error) {
	if pool == nil || keys == nil || auditStore == nil || identities == nil {
		return nil, errors.New("PostgreSQL, ANUBIS keys, identity store, and audit store are required")
	}
	return &Service{pool: pool, keys: keys, audit: auditStore, identities: identities}, nil
}

type CAOptions struct {
	CommonName   string
	Validity     time.Duration
	PathLen      int
	PathLenZero  bool
	KeyAlgorithm string
}

// CreateRoot creates a software-backed P-256 key inside ANUBIS and returns
// only its reference and a self-signed public CA certificate.
func (s *Service) CreateRoot(ctx context.Context, organizationID, projectID string, opts CAOptions, actor Actor) (KeyReference, []byte, error) {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.ManageCertificates); err != nil {
		return KeyReference{}, nil, err
	}
	if err := validateCAOptions(opts, true); err != nil {
		return KeyReference{}, nil, err
	}
	ref, public, err := s.createKey(ctx, organizationID, projectID, actor, "ca_signing", normalizedCAKeyAlgorithm(opts.KeyAlgorithm))
	if err != nil {
		return KeyReference{}, nil, err
	}
	keepKey := false
	defer func() {
		if !keepKey {
			_ = s.SetKeyStatus(context.Background(), organizationID, projectID, ref, "destroyed", actor)
		}
	}()
	serial, err := randomSerial()
	if err != nil {
		return KeyReference{}, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: opts.CommonName},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(opts.Validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: opts.PathLen, MaxPathLenZero: opts.PathLenZero,
		SubjectKeyId: subjectKeyID(public),
	}
	der, err := s.withSigner(ctx, organizationID, projectID, ref, func(priv crypto.Signer) ([]byte, error) {
		return x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, priv)
	})
	if err != nil {
		return KeyReference{}, nil, errors.Join(errors.New("self-sign root CA"), err)
	}
	if err := s.record(ctx, organizationID, actor, "anubis.certificate_key.create", ref.ID); err != nil {
		return KeyReference{}, nil, err
	}
	keepKey = true
	return ref, der, nil
}

// SetKeyStatus disables signing, re-enables a retained key, or destroys the
// encrypted private material while preserving public metadata and references.
func (s *Service) SetKeyStatus(ctx context.Context, organizationID, projectID string, ref KeyReference, status string, actor Actor) error {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.ManageCertificates); err != nil {
		return err
	}
	if !validID(organizationID) || !validID(projectID) || !validReference(ref) || !validActor(actor) ||
		(status != "active" && status != "disabled" && status != "destroyed") {
		return errors.New("invalid certificate signing key lifecycle request")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return errors.New("begin certificate signing key lifecycle update")
	}
	defer tx.Rollback(ctx)
	var commandTag pgconn.CommandTag
	if status == "destroyed" {
		commandTag, err = tx.Exec(ctx, `UPDATE anubis_certificate_signing_keys SET status='destroyed',wrapped_dek=NULL,
			private_key_nonce=NULL,encrypted_private_key=NULL,destroyed_at=now()
			WHERE key_id=$1 AND key_version=$2 AND organization_id=$3 AND project_id=$4 AND status<>'destroyed'`,
			ref.ID, ref.Version, organizationID, projectID)
	} else {
		commandTag, err = tx.Exec(ctx, `UPDATE anubis_certificate_signing_keys SET status=$1
			WHERE key_id=$2 AND key_version=$3 AND organization_id=$4 AND project_id=$5 AND status<>'destroyed'`,
			status, ref.ID, ref.Version, organizationID, projectID)
	}
	if err != nil || commandTag.RowsAffected() != 1 {
		if status == "destroyed" {
			var current string
			if lookupErr := tx.QueryRow(ctx, `SELECT status FROM anubis_certificate_signing_keys WHERE key_id=$1 AND key_version=$2 AND organization_id=$3 AND project_id=$4`, ref.ID, ref.Version, organizationID, projectID).Scan(&current); lookupErr == nil && current == "destroyed" {
				if commitErr := tx.Commit(ctx); commitErr == nil {
					return nil
				}
			}
		}
		return errors.New("certificate signing key lifecycle update failed")
	}
	if err := s.audit.AppendInTransaction(ctx, tx, audit.Event{Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
		Action: "anubis.certificate_key." + status, ResourceType: "certificate-signing-key", ResourceID: ref.ID,
		Outcome: "success", RequestID: actor.RequestID}); err != nil {
		return errors.New("audit certificate signing key lifecycle update")
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.New("commit certificate signing key lifecycle update")
	}
	return nil
}

func (s *Service) CreateACMEAccountKey(ctx context.Context, organizationID, projectID string, actor Actor) (KeyReference, crypto.PublicKey, error) {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.ManageCertificates); err != nil {
		return KeyReference{}, nil, err
	}
	ref, public, err := s.createKey(ctx, organizationID, projectID, actor, "acme_account", "ECDSA_P256")
	if err != nil {
		return KeyReference{}, nil, err
	}
	keepKey := false
	defer func() {
		if !keepKey {
			_ = s.SetKeyStatus(context.Background(), organizationID, projectID, ref, "destroyed", actor)
		}
	}()
	if err := s.record(ctx, organizationID, actor, "anubis.acme_account_key.create", ref.ID); err != nil {
		return KeyReference{}, nil, err
	}
	keepKey = true
	return ref, public, nil
}

func (s *Service) ACMEAccountPublicKey(ctx context.Context, organizationID, projectID string, ref KeyReference) (crypto.PublicKey, error) {
	if !validID(organizationID) || !validID(projectID) || !validReference(ref) {
		return nil, errors.New("invalid ACME account key reference")
	}
	var publicDER []byte
	var status, purpose string
	err := s.pool.QueryRow(ctx, `SELECT public_key_der,status,key_purpose FROM anubis_certificate_signing_keys WHERE key_id=$1 AND key_version=$2 AND organization_id=$3 AND project_id=$4`, ref.ID, ref.Version, organizationID, projectID).Scan(&publicDER, &status, &purpose)
	if err != nil || status != "active" || purpose != "acme_account" {
		return nil, errors.New("ACME account key is unavailable")
	}
	defer clear(publicDER)
	public, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return nil, errors.New("decode ACME account public key")
	}
	return public, nil
}

// SignACMEAccountRequest is a purpose-limited signature operation for the
// RFC 8555 account key. It accepts only ES256 digests and never returns key
// material.
func (s *Service) SignACMEAccountRequest(ctx context.Context, organizationID, projectID string, ref KeyReference, digest []byte, opts crypto.SignerOpts, actor Actor) ([]byte, error) {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.IssueCertificates); err != nil {
		return nil, err
	}
	if len(digest) != 32 || opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("invalid ACME account signing request")
	}
	signature, err := s.withSignerPurpose(ctx, organizationID, projectID, ref, "acme_account", func(priv crypto.Signer) ([]byte, error) { return priv.Sign(rand.Reader, digest, opts) })
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, organizationID, actor, "anubis.acme_account.sign", ref.ID); err != nil {
		clear(signature)
		return nil, err
	}
	return signature, nil
}

// CreateIntermediate generates the subordinate key in ANUBIS and signs its
// certificate with the parent ANUBIS key. The parent private key is never
// returned to HORUS.
func (s *Service) CreateIntermediate(ctx context.Context, organizationID, projectID string,
	parentRef KeyReference, parentDER []byte, opts CAOptions, actor Actor) (KeyReference, []byte, error) {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.ManageCertificates); err != nil {
		return KeyReference{}, nil, err
	}
	if err := validateCAOptions(opts, false); err != nil {
		return KeyReference{}, nil, err
	}
	parent, err := x509.ParseCertificate(parentDER)
	if err != nil || !parent.IsCA || parent.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().After(parent.NotAfter) {
		return KeyReference{}, nil, errors.New("parent certificate cannot issue CA certificates")
	}
	ref, public, err := s.createKey(ctx, organizationID, projectID, actor, "ca_signing", normalizedCAKeyAlgorithm(opts.KeyAlgorithm))
	if err != nil {
		return KeyReference{}, nil, err
	}
	keepKey := false
	defer func() {
		if !keepKey {
			_ = s.SetKeyStatus(context.Background(), organizationID, projectID, ref, "destroyed", actor)
		}
	}()
	serial, err := randomSerial()
	if err != nil {
		return KeyReference{}, nil, err
	}
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	if notBefore.Before(parent.NotBefore) {
		notBefore = parent.NotBefore
	}
	notAfter := now.Add(opts.Validity)
	if notAfter.After(parent.NotAfter) {
		notAfter = parent.NotAfter
	}
	if !notAfter.After(notBefore) {
		return KeyReference{}, nil, errors.New("intermediate validity exceeds parent certificate")
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: opts.CommonName},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: opts.PathLen, MaxPathLenZero: opts.PathLenZero,
		SubjectKeyId: subjectKeyID(public), AuthorityKeyId: append([]byte(nil), parent.SubjectKeyId...),
	}
	der, err := s.withSigner(ctx, organizationID, projectID, parentRef, func(priv crypto.Signer) ([]byte, error) {
		if !samePublicKey(parent.PublicKey, priv.Public()) {
			return nil, errors.New("parent certificate does not match ANUBIS key reference")
		}
		return x509.CreateCertificate(rand.Reader, tmpl, parent, public, priv)
	})
	if err != nil {
		return KeyReference{}, nil, errors.Join(errors.New("sign intermediate CA"), err)
	}
	if err := s.record(ctx, organizationID, actor, "anubis.certificate_key.create", ref.ID); err != nil {
		return KeyReference{}, nil, err
	}
	keepKey = true
	return ref, der, nil
}

type IssuancePolicy struct {
	MaxValidity           time.Duration
	AllowedDNS            []string
	AllowedIPCIDRs        []string
	AllowedEmailDomains   []string
	AllowIP               bool
	AllowEmail            bool
	AllowedEKUs           []x509.ExtKeyUsage
	RequiredEKUs          []x509.ExtKeyUsage
	KeyUsage              x509.KeyUsage
	Purpose               string
	CRLDistributionPoints []string
	OCSPServer            []string
}

// SignCertificate validates a CSR and issuer-specific policy inside ANUBIS,
// then returns a DER certificate. It does not expose the signing key.
func (s *Service) SignCertificate(ctx context.Context, organizationID, projectID string,
	ref KeyReference, issuerDER, csrDER []byte, policy IssuancePolicy, actor Actor) (result []byte, resultErr error) {
	if err := s.authorize(ctx, organizationID, projectID, actor, authorization.IssueCertificates); err != nil {
		return nil, err
	}
	ctx, span := otel.Tracer("rivergate/anubis/signing").Start(ctx, "anubis.certificate_signing")
	span.SetAttributes(attribute.String("organization.id", organizationID), attribute.String("anubis.operation", "certificate_signing"))
	defer func() {
		if resultErr != nil {
			span.SetStatus(codes.Error, "certificate signing failed")
			auditCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if auditErr := s.audit.Append(auditCtx, audit.Event{Organization: organizationID, ActorType: actor.Type, ActorID: actor.ID,
				Action: "anubis.certificate.sign", ResourceType: "certificate-signing-key", ResourceID: "operation",
				Outcome: "failure", RequestID: actor.RequestID}); auditErr != nil {
				resultErr = errors.New("certificate signing result could not be durably audited")
			}
		}
		span.End()
	}()
	if len(csrDER) == 0 || len(csrDER) > 64*1024 || policy.MaxValidity <= 0 || policy.MaxValidity > 397*24*time.Hour ||
		policy.Purpose == "" || len(policy.AllowedEKUs) == 0 {
		return nil, errors.New("invalid certificate signing policy or CSR")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || !supportedPublicKey(csr.PublicKey) {
		return nil, errors.New("CSR signature or public key is invalid")
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().After(issuer.NotAfter) {
		return nil, errors.New("issuer certificate cannot issue leaf certificates")
	}
	if len(csr.EmailAddresses) > 0 && (!policy.AllowEmail || len(policy.AllowedEmailDomains) == 0) || len(csr.IPAddresses) > 0 && (!policy.AllowIP || len(policy.AllowedIPCIDRs) == 0) ||
		len(csr.URIs) > 0 || len(csr.DNSNames) == 0 && len(csr.IPAddresses) == 0 && len(csr.EmailAddresses) == 0 {
		return nil, errors.New("CSR contains SAN types not allowed by issuer policy")
	}
	for _, dns := range csr.DNSNames {
		if !allowedDNSName(dns, policy.AllowedDNS) {
			return nil, errors.New("CSR DNS name is outside issuer policy")
		}
	}
	for _, address := range csr.IPAddresses {
		if address == nil || address.To16() == nil || !allowedIP(address, policy.AllowedIPCIDRs) {
			return nil, errors.New("CSR contains an invalid IP address")
		}
	}
	for _, email := range csr.EmailAddresses {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email || strings.Contains(email, "\n") ||
			!allowedDNSName(strings.Split(email, "@")[len(strings.Split(email, "@"))-1], policy.AllowedEmailDomains) {
			return nil, errors.New("CSR contains an invalid email SAN")
		}
	}
	for _, eku := range csrRequestedEKUs(csr) {
		if !containsEKU(policy.AllowedEKUs, eku) {
			return nil, errors.New("CSR requests an extended key usage outside issuer policy")
		}
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notBefore := now.Add(-time.Minute)
	if notBefore.Before(issuer.NotBefore) {
		notBefore = issuer.NotBefore
	}
	notAfter := now.Add(policy.MaxValidity)
	if notAfter.After(issuer.NotAfter) {
		notAfter = issuer.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("issuer expires before the requested certificate can be valid")
	}
	commonName := csr.Subject.CommonName
	if commonName != "" && strings.Contains(commonName, ".") && !allowedDNSName(commonName, policy.AllowedDNS) {
		return nil, errors.New("CSR common name is outside issuer policy")
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     append([]string(nil), csr.DNSNames...), IPAddresses: cloneIPs(csr.IPAddresses),
		EmailAddresses:        append([]string(nil), csr.EmailAddresses...),
		CRLDistributionPoints: append([]string(nil), policy.CRLDistributionPoints...),
		OCSPServer:            append([]string(nil), policy.OCSPServer...),
		NotBefore:             notBefore, NotAfter: notAfter, KeyUsage: policy.KeyUsage,
		ExtKeyUsage:           append([]x509.ExtKeyUsage(nil), policy.RequiredEKUs...),
		BasicConstraintsValid: true, AuthorityKeyId: append([]byte(nil), issuer.SubjectKeyId...),
	}
	if tmpl.KeyUsage == 0 {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if _, ok := csr.PublicKey.(*rsa.PublicKey); ok {
			tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
	}
	for _, eku := range policy.RequiredEKUs {
		if !containsEKU(tmpl.ExtKeyUsage, eku) {
			tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, eku)
		}
	}
	if len(tmpl.ExtKeyUsage) == 0 {
		tmpl.ExtKeyUsage = append([]x509.ExtKeyUsage(nil), policy.AllowedEKUs...)
	}
	der, err := s.withSigner(ctx, organizationID, projectID, ref, func(priv crypto.Signer) ([]byte, error) {
		if !samePublicKey(issuer.PublicKey, priv.Public()) {
			return nil, errors.New("issuer certificate does not match ANUBIS key reference")
		}
		return x509.CreateCertificate(rand.Reader, tmpl, issuer, csr.PublicKey, priv)
	})
	if err != nil {
		return nil, errors.Join(errors.New("sign certificate"), err)
	}
	if err := s.record(ctx, organizationID, actor, "anubis.certificate.sign", hex.EncodeToString(serial.Bytes())); err != nil {
		return nil, err
	}
	return der, nil
}

// CreateCRL and CreateOCSPResponse keep signing operations inside ANUBIS while
// allowing HORUS to supply revocation state and public issuer certificates.
func (s *Service) CreateCRL(ctx context.Context, organizationID, projectID string, ref KeyReference,
	issuerDER []byte, number int64, revoked []x509.RevocationListEntry, thisUpdate, nextUpdate time.Time, actor Actor) ([]byte, error) {
	if actor.Type != "horus-public" {
		if err := s.authorize(ctx, organizationID, projectID, actor, authorization.IssueCertificates); err != nil {
			return nil, err
		}
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || number <= 0 || !nextUpdate.After(thisUpdate) || !issuer.IsCA {
		return nil, errors.New("invalid CRL request")
	}
	tmpl := &x509.RevocationList{Number: big.NewInt(number), RevokedCertificateEntries: revoked,
		ThisUpdate: thisUpdate, NextUpdate: nextUpdate}
	der, err := s.withSigner(ctx, organizationID, projectID, ref, func(priv crypto.Signer) ([]byte, error) {
		if !samePublicKey(issuer.PublicKey, priv.Public()) {
			return nil, errors.New("issuer certificate does not match ANUBIS key reference")
		}
		return x509.CreateRevocationList(rand.Reader, tmpl, issuer, priv)
	})
	if err == nil {
		err = s.record(ctx, organizationID, actor, "anubis.certificate.crl_sign", fmt.Sprint(number))
	}
	return der, err
}

func (s *Service) CreateOCSPResponse(ctx context.Context, organizationID, projectID string, ref KeyReference,
	issuerDER []byte, response ocsp.Response, actor Actor) ([]byte, error) {
	if actor.Type != "horus-public" {
		if err := s.authorize(ctx, organizationID, projectID, actor, authorization.IssueCertificates); err != nil {
			return nil, err
		}
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || !issuer.IsCA {
		return nil, errors.New("invalid OCSP issuer")
	}
	der, err := s.withSigner(ctx, organizationID, projectID, ref, func(priv crypto.Signer) ([]byte, error) {
		if !samePublicKey(issuer.PublicKey, priv.Public()) {
			return nil, errors.New("issuer certificate does not match ANUBIS key reference")
		}
		switch priv.Public().(type) {
		case *ecdsa.PublicKey, *rsa.PublicKey:
		default:
			return nil, errors.New("OCSP signer does not support this CA key algorithm")
		}
		return ocsp.CreateResponse(issuer, issuer, response, priv)
	})
	if err == nil {
		err = s.record(ctx, organizationID, actor, "anubis.certificate.ocsp_sign", response.SerialNumber.Text(16))
	}
	return der, err
}

func (s *Service) createKey(ctx context.Context, organizationID, projectID string, actor Actor, purpose, keyAlgorithm string) (KeyReference, crypto.PublicKey, error) {
	if !validID(organizationID) || !validID(projectID) || !validActor(actor) {
		return KeyReference{}, nil, errors.New("invalid certificate key request")
	}
	keyAlgorithm = normalizedCAKeyAlgorithm(keyAlgorithm)
	var private crypto.Signer
	switch keyAlgorithm {
	case "ECDSA_P256":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return KeyReference{}, nil, errors.New("generate certificate signing key")
		}
		defer key.D.SetInt64(0)
		private = key
	case "ML_DSA_44", "ML_DSA_65", "ML_DSA_87":
		params := map[string]mldsa.Parameters{
			"ML_DSA_44": mldsa.MLDSA44(),
			"ML_DSA_65": mldsa.MLDSA65(),
			"ML_DSA_87": mldsa.MLDSA87(),
		}[keyAlgorithm]
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			return KeyReference{}, nil, errors.New("generate ML-DSA certificate signing key")
		}
		private = key
	default:
		return KeyReference{}, nil, errors.New("unsupported certificate signing algorithm")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return KeyReference{}, nil, errors.New("encode certificate signing key")
	}
	defer clear(privateDER)
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return KeyReference{}, nil, errors.New("generate certificate key DEK")
	}
	defer clear(dek)
	var keyID [16]byte
	if _, err := rand.Read(keyID[:]); err != nil {
		return KeyReference{}, nil, errors.New("generate certificate key reference")
	}
	ref := KeyReference{ID: hex.EncodeToString(keyID[:]), Version: 1}
	aad := privateKeyAAD(organizationID, projectID, ref)
	nonce, ciphertext, err := cryptography.Seal(dek, privateDER, aad)
	if err != nil {
		return KeyReference{}, nil, err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return KeyReference{}, nil, errors.New("encode certificate public key")
	}
	var wrappedDEK []byte
	var parent keymanagement.Reference
	err = s.keys.WithProjectKey(ctx, organizationID, projectID, func(projectKey []byte, projectRef keymanagement.Reference) error {
		parent = projectRef
		context := cryptography.KeyWrapContext{OrganizationID: organizationID, ProjectID: projectID,
			ParentKeyID: projectRef.ID, ParentKeyVersion: projectRef.Version,
			ChildKeyID: ref.ID, ChildKeyVersion: ref.Version, Purpose: "horus-ca-key-dek"}
		var err error
		wrappedDEK, err = cryptography.WrapKey(projectKey, dek, context)
		return err
	})
	if err != nil {
		clear(ciphertext)
		return KeyReference{}, nil, errors.New("wrap certificate key DEK")
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO anubis_certificate_signing_keys
		(key_id,key_version,organization_id,project_id,key_algorithm,key_purpose,status,project_key_id,project_key_version,
		wrapped_dek,private_key_nonce,encrypted_private_key,public_key_der,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10,$11,$12,$13)`, ref.ID, ref.Version,
		organizationID, projectID, keyAlgorithm, purpose, parent.ID, parent.Version, wrappedDEK, nonce, ciphertext, publicDER, actor.ID)
	clear(wrappedDEK)
	clear(ciphertext)
	if err != nil {
		return KeyReference{}, nil, errors.New("persist encrypted certificate signing key")
	}
	return ref, private.Public(), nil
}

func normalizedCAKeyAlgorithm(value string) string {
	if value == "" {
		return "ECDSA_P256"
	}
	return value
}

func (s *Service) withSigner(ctx context.Context, org, project string, ref KeyReference, use func(crypto.Signer) ([]byte, error)) ([]byte, error) {
	return s.withSignerPurpose(ctx, org, project, ref, "ca_signing", use)
}

func (s *Service) withSignerPurpose(ctx context.Context, org, project string, ref KeyReference, expectedPurpose string, use func(crypto.Signer) ([]byte, error)) ([]byte, error) {
	if !validID(org) || !validID(project) || !validReference(ref) || use == nil {
		return nil, errors.New("invalid certificate signing request")
	}
	var parent keymanagement.Reference
	var wrapped, nonce, encrypted []byte
	var publicDER []byte
	var status, purpose, keyAlgorithm string
	err := s.pool.QueryRow(ctx, `SELECT project_key_id,project_key_version,wrapped_dek,private_key_nonce,
		encrypted_private_key,public_key_der,status,key_purpose,key_algorithm FROM anubis_certificate_signing_keys
		WHERE key_id=$1 AND key_version=$2 AND organization_id=$3 AND project_id=$4`,
		ref.ID, ref.Version, org, project).Scan(&parent.ID, &parent.Version, &wrapped, &nonce, &encrypted, &publicDER, &status, &purpose, &keyAlgorithm)
	if err != nil || status != "active" || purpose != expectedPurpose {
		return nil, errors.New("certificate signing key is unavailable")
	}
	defer clear(wrapped)
	defer clear(nonce)
	defer clear(encrypted)
	defer clear(publicDER)
	var result []byte
	err = s.keys.WithProjectKeyVersion(ctx, org, project, parent, func(projectKey []byte, _ keymanagement.Reference) error {
		wrapContext := cryptography.KeyWrapContext{OrganizationID: org, ProjectID: project,
			ParentKeyID: parent.ID, ParentKeyVersion: parent.Version,
			ChildKeyID: ref.ID, ChildKeyVersion: ref.Version, Purpose: "horus-ca-key-dek"}
		dek, err := cryptography.UnwrapKey(projectKey, wrapped, wrapContext)
		if err != nil || len(dek) != 32 {
			clear(dek)
			return errors.New("certificate key DEK is unavailable")
		}
		defer clear(dek)
		privateDER, err := cryptography.Open(dek, nonce, encrypted, privateKeyAAD(org, project, ref))
		if err != nil {
			return errors.New("certificate private key authentication failed")
		}
		defer clear(privateDER)
		parsed, err := x509.ParsePKCS8PrivateKey(privateDER)
		if err != nil {
			return errors.New("decode certificate private key")
		}
		if key, ok := parsed.(*ecdsa.PrivateKey); ok {
			defer key.D.SetInt64(0)
		}
		priv, ok := parsed.(crypto.Signer)
		if !ok {
			return errors.New("certificate private key is not a signer")
		}
		pub, err := x509.ParsePKIXPublicKey(publicDER)
		if err != nil || !samePublicKey(pub, priv.Public()) || keyAlgorithmForPublic(pub) != keyAlgorithm {
			return errors.New("certificate public key metadata does not match protected key")
		}
		result, err = use(priv)
		return err
	})
	if err != nil {
		clear(result)
		return nil, err
	}
	return result, nil
}

func (s *Service) authorize(ctx context.Context, org, project string, actor Actor, action authorization.Action) error {
	if actor.Type != "human" && actor.Type != "workload" {
		return errors.New("certificate operation actor is not authorized")
	}
	allowed, err := s.identities.Authorize(ctx, actor.ID, org, authorization.Project, project, action)
	if err != nil || !allowed {
		return errors.New("certificate operation is not authorized")
	}
	return nil
}

func (s *Service) record(ctx context.Context, org string, actor Actor, action, resource string) error {
	return s.audit.Append(ctx, audit.Event{Organization: org, ActorType: actor.Type, ActorID: actor.ID,
		Action: action, ResourceType: "certificate-signing-key", ResourceID: resource, Outcome: "success", RequestID: actor.RequestID})
}

func validateCAOptions(opts CAOptions, root bool) error {
	if strings.TrimSpace(opts.CommonName) == "" || len(opts.CommonName) > 255 || opts.Validity < 24*time.Hour ||
		opts.Validity > 10*365*24*time.Hour || opts.PathLen < 0 || opts.PathLen > 8 {
		return errors.New("invalid CA certificate options")
	}
	switch normalizedCAKeyAlgorithm(opts.KeyAlgorithm) {
	case "ECDSA_P256", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87":
	default:
		return errors.New("unsupported CA signing key algorithm")
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 159)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil || serial.Sign() <= 0 {
		return nil, errors.New("generate certificate serial number")
	}
	return serial, nil
}

func subjectKeyID(public crypto.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(public)
	hash := sha1.Sum(der)
	return hash[:]
}

func samePublicKey(a, b crypto.PublicKey) bool {
	left, err1 := x509.MarshalPKIXPublicKey(a)
	right, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(left, right)
}

func supportedPublicKey(public crypto.PublicKey) bool {
	switch key := public.(type) {
	case *rsa.PublicKey:
		return key.N != nil && key.N.BitLen() >= 2048 && (key.E == 65537 || key.E == 3)
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() || key.Curve == elliptic.P384()
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	case *mldsa.PublicKey:
		switch key.Parameters() {
		case mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87():
			return true
		}
	default:
		return false
	}
	return false
}

func keyAlgorithmForPublic(public crypto.PublicKey) string {
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			return "ECDSA_P256"
		}
	case *mldsa.PublicKey:
		switch key.Parameters() {
		case mldsa.MLDSA44():
			return "ML_DSA_44"
		case mldsa.MLDSA65():
			return "ML_DSA_65"
		case mldsa.MLDSA87():
			return "ML_DSA_87"
		}
	}
	return ""
}

func allowedDNSName(name string, suffixes []string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || len(name) > 253 || strings.Contains(name, "*") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	for _, suffix := range suffixes {
		suffix = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(suffix), "."), ".")
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}

func allowedIP(address net.IP, cidrs []string) bool {
	for _, value := range cidrs {
		_, network, err := net.ParseCIDR(value)
		if err == nil && network.Contains(address) {
			return true
		}
	}
	return false
}

func containsEKU(values []x509.ExtKeyUsage, target x509.ExtKeyUsage) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func csrRequestedEKUs(csr *x509.CertificateRequest) []x509.ExtKeyUsage {
	// EKU OIDs are intentionally rejected by default; x509 does not map the
	// requested extension into a parsed field on CertificateRequest.
	var result []x509.ExtKeyUsage
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
		}
	}
	return result
}

func cloneIPs(values []net.IP) []net.IP {
	result := make([]net.IP, len(values))
	for i := range values {
		result[i] = append(net.IP(nil), values[i]...)
	}
	return result
}

func privateKeyAAD(org, project string, ref KeyReference) []byte {
	return []byte("RIVERGATE-ANUBIS-HORUS-KEY\x00" + org + "\x00" + project + "\x00" + ref.ID + "\x00" + fmt.Sprint(ref.Version))
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validReference(ref KeyReference) bool { return len(ref.ID) == 32 && ref.Version > 0 }
func validActor(actor Actor) bool {
	return validID(actor.Type) && validID(actor.ID) && validID(actor.RequestID)
}
func validID(value string) bool {
	return len(value) > 0 && len(value) <= 255 && !strings.ContainsAny(value, "\x00\n\r")
}
