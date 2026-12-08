package keyprovider

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	cryptography "github.com/rivergate-dev/rivergate/internal/anubis/encryption"
)

const maxCloudResponse = 1 << 20

var cloudResourcePart = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)

type CloudConfig struct {
	Provider     string
	KeyID        string
	KeyVersion   uint32
	AWSRegion    string
	RetainedKeys []Reference
}

type cloudBackend interface {
	Encrypt(context.Context, string, []byte, cryptography.KeyWrapContext) ([]byte, error)
	Decrypt(context.Context, string, []byte, cryptography.KeyWrapContext) ([]byte, error)
}

// CloudKeyProvider wraps Rivergate child keys with a native cloud KMS key.
// Only encrypted child-key bytes and provider references leave the process.
type CloudKeyProvider struct {
	active  Reference
	allowed map[string]struct{}
	backend cloudBackend
	client  *http.Client
}

func NewCloudKeyProvider(ctx context.Context, config CloudConfig) (*CloudKeyProvider, error) {
	if config.KeyID == "" || len(config.KeyID) > 2048 || config.KeyVersion == 0 {
		return nil, errors.New("external KMS key ID and version are required")
	}
	active := Reference{ID: config.KeyID, Version: config.KeyVersion}
	allowed := map[string]struct{}{referenceKey(active): {}}
	for _, retained := range config.RetainedKeys {
		if retained.ID == "" || len(retained.ID) > 2048 || retained.Version == 0 {
			return nil, errors.New("external KMS retained key reference is invalid")
		}
		allowed[referenceKey(retained)] = struct{}{}
	}
	provider := &CloudKeyProvider{active: active, allowed: allowed}
	switch strings.ToLower(strings.TrimSpace(config.Provider)) {
	case "aws":
		if !validAWSKMSKeyARN(config.KeyID, config.AWSRegion) {
			return nil, errors.New("AWS KMS requires a key ARN and region")
		}
		provider.backend = &awsKMS{region: config.AWSRegion, credentials: &awsCredentialSource{}}
		provider.client = noRedirectClient(&http.Client{Timeout: 15 * time.Second})
	case "gcp", "google":
		if !validGCPKeyID(config.KeyID) {
			return nil, errors.New("Google Cloud KMS requires a cryptoKey resource name")
		}
		source, err := googleTokenSource(ctx)
		if err != nil {
			return nil, errors.New("configure Google Cloud Application Default Credentials")
		}
		client := oauth2.NewClient(ctx, source)
		client.Timeout = 15 * time.Second
		provider.client = noRedirectClient(client)
		provider.backend = &googleKMS{client: provider.client}
	case "azure", "azure-key-vault":
		if !validAzureKeyURI(config.KeyID) {
			return nil, errors.New("Azure Key Vault requires a versioned HTTPS key URI")
		}
		source, err := azureTokenSource(ctx)
		if err != nil {
			return nil, err
		}
		client := oauth2.NewClient(ctx, source)
		client.Timeout = 15 * time.Second
		provider.client = noRedirectClient(client)
		provider.backend = &azureKeyVault{client: provider.client}
	default:
		return nil, errors.New("ROOT_KEY_PROVIDER must be local, aws, gcp, or azure")
	}
	for _, retained := range config.RetainedKeys {
		valid := false
		switch strings.ToLower(strings.TrimSpace(config.Provider)) {
		case "aws":
			valid = validAWSKMSKeyARN(retained.ID, config.AWSRegion)
		case "gcp", "google":
			valid = validGCPKeyID(retained.ID)
		case "azure", "azure-key-vault":
			valid = validAzureKeyURI(retained.ID)
		}
		if !valid {
			return nil, errors.New("external KMS retained key reference does not match its provider")
		}
	}
	return provider, nil
}

func (p *CloudKeyProvider) ActiveKey() Reference { return p.active }

func (p *CloudKeyProvider) Wrap(ctx context.Context, parent Reference, child []byte, wrapContext cryptography.KeyWrapContext) ([]byte, error) {
	if parent != p.active || len(child) != cryptography.AES256KeySize ||
		wrapContext.ParentKeyID != parent.ID || wrapContext.ParentKeyVersion != parent.Version {
		return nil, errors.New("external KMS wrapping reference is invalid")
	}
	return p.backend.Encrypt(ctx, parent.ID, child, wrapContext)
}

func (p *CloudKeyProvider) Unwrap(ctx context.Context, parent Reference, wrapped []byte, wrapContext cryptography.KeyWrapContext) ([]byte, error) {
	if _, ok := p.allowed[referenceKey(parent)]; !ok || parent.ID != wrapContext.ParentKeyID ||
		parent.Version != wrapContext.ParentKeyVersion || len(wrapped) == 0 || len(wrapped) > 64*1024 {
		return nil, errors.New("external KMS unwrapping reference is invalid")
	}
	child, err := p.backend.Decrypt(ctx, parent.ID, wrapped, wrapContext)
	if err != nil || len(child) != cryptography.AES256KeySize {
		clear(child)
		return nil, errors.New("external KMS could not unwrap the child key")
	}
	return child, nil
}

func (p *CloudKeyProvider) Close() {
	if p.client != nil {
		if transport, ok := p.client.Transport.(*oauth2.Transport); ok {
			if closer, ok := transport.Base.(*http.Transport); ok {
				closer.CloseIdleConnections()
			}
		}
	}
}

func referenceKey(ref Reference) string {
	return ref.ID + "\x00" + strconv.FormatUint(uint64(ref.Version), 10)
}

func cloudAAD(context cryptography.KeyWrapContext) ([]byte, error) {
	return cryptography.KeyWrapAAD(context)
}

type awsKMS struct {
	region      string
	credentials *awsCredentialSource
}

func (a *awsKMS) Encrypt(ctx context.Context, keyID string, plaintext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	aad, err := cloudAAD(wrap)
	if err != nil {
		return nil, errors.New("invalid AWS KMS key context")
	}
	response, err := a.call(ctx, "TrentService.Encrypt", map[string]any{
		"KeyId": keyID, "Plaintext": base64.StdEncoding.EncodeToString(plaintext), "EncryptionContext": awsEncryptionContext(wrap, aad),
	})
	if err != nil {
		return nil, err
	}
	var result struct {
		CiphertextBlob string `json:"CiphertextBlob"`
	}
	if json.Unmarshal(response, &result) != nil || result.CiphertextBlob == "" {
		return nil, errors.New("AWS KMS returned an invalid encrypt response")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(result.CiphertextBlob)
	if err != nil || len(ciphertext) > 64*1024 {
		return nil, errors.New("AWS KMS returned invalid ciphertext")
	}
	return ciphertext, nil
}

func (a *awsKMS) Decrypt(ctx context.Context, keyID string, ciphertext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	aad, err := cloudAAD(wrap)
	if err != nil {
		return nil, errors.New("invalid AWS KMS key context")
	}
	response, err := a.call(ctx, "TrentService.Decrypt", map[string]any{
		"KeyId": keyID, "CiphertextBlob": base64.StdEncoding.EncodeToString(ciphertext),
		"EncryptionContext": awsEncryptionContext(wrap, aad),
	})
	if err != nil {
		return nil, err
	}
	var result struct {
		Plaintext string `json:"Plaintext"`
		KeyID     string `json:"KeyId"`
	}
	if json.Unmarshal(response, &result) != nil || result.Plaintext == "" || !sameAWSKeyID(result.KeyID, keyID) {
		return nil, errors.New("AWS KMS returned an invalid decrypt response")
	}
	plain, err := base64.StdEncoding.DecodeString(result.Plaintext)
	if err != nil || len(plain) != cryptography.AES256KeySize {
		clear(plain)
		return nil, errors.New("AWS KMS returned invalid key material")
	}
	return plain, nil
}

func (a *awsKMS) call(ctx context.Context, target string, body any) ([]byte, error) {
	credentials, err := a.credentials.retrieve(ctx)
	if err != nil {
		return nil, errors.New("AWS KMS credentials are unavailable")
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, errors.New("encode AWS KMS request")
	}
	defer clear(encoded)
	suffix := "amazonaws.com"
	if strings.HasPrefix(a.region, "cn-") {
		suffix = "amazonaws.com.cn"
	}
	endpoint := "https://kms." + a.region + "." + suffix + "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, errors.New("create AWS KMS request")
	}
	request.Header.Set("Content-Type", "application/x-amz-json-1.1")
	request.Header.Set("X-Amz-Target", target)
	if err := signAWSRequest(request, encoded, credentials, a.region, time.Now().UTC()); err != nil {
		return nil, err
	}
	response, err := (&http.Client{Timeout: 15 * time.Second, CheckRedirect: rejectRedirect}).Do(request)
	if err != nil {
		return nil, errors.New("AWS KMS is unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxCloudResponse+1))
	if err != nil || len(data) > maxCloudResponse {
		clear(data)
		return nil, errors.New("AWS KMS response is invalid")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		clear(data)
		return nil, errors.New("AWS KMS operation failed")
	}
	return data, nil
}

func awsEncryptionContext(w cryptography.KeyWrapContext, aad []byte) map[string]string {
	hash := sha256.Sum256(aad)
	projectID := w.ProjectID
	if projectID == "" {
		projectID = "none"
	}
	return map[string]string{"rivergate_aad_sha256": hex.EncodeToString(hash[:]),
		"organization_id": w.OrganizationID, "project_id": projectID,
		"parent_key_id": w.ParentKeyID, "parent_key_version": strconv.FormatUint(uint64(w.ParentKeyVersion), 10),
		"child_key_id": w.ChildKeyID, "child_key_version": strconv.FormatUint(uint64(w.ChildKeyVersion), 10), "purpose": w.Purpose}
}

func sameAWSKeyID(actual, expected string) bool {
	return strings.EqualFold(strings.TrimSpace(actual), strings.TrimSpace(expected))
}

type awsCredentials struct {
	AccessKey    string
	SecretKey    string
	SessionToken string
	Expiration   time.Time
}
type awsCredentialSource struct {
	mu     sync.Mutex
	cached awsCredentials
}

func (s *awsCredentialSource) retrieve(ctx context.Context) (awsCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached.AccessKey != "" && (s.cached.Expiration.IsZero() || time.Until(s.cached.Expiration) > 5*time.Minute) {
		return s.cached, nil
	}
	credentials, err := loadAWSCredentials(ctx)
	if err != nil {
		return awsCredentials{}, err
	}
	s.cached = credentials
	return credentials, nil
}

func loadAWSCredentials(ctx context.Context) (awsCredentials, error) {
	access, secret := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	if access != "" && secret != "" {
		return awsCredentials{AccessKey: access, SecretKey: secret, SessionToken: os.Getenv("AWS_SESSION_TOKEN")}, nil
	}
	if roleARN, tokenFile := strings.TrimSpace(os.Getenv("AWS_ROLE_ARN")), strings.TrimSpace(os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")); roleARN != "" && tokenFile != "" {
		return fetchAWSWebIdentityCredentials(ctx, roleARN, tokenFile)
	}
	if uri := containerCredentialsURI(); uri != "" {
		return fetchAWSCredentials(ctx, uri, containerCredentialToken())
	}
	return fetchIMDSCredentials(ctx)
}

func fetchAWSWebIdentityCredentials(ctx context.Context, roleARN, tokenFile string) (awsCredentials, error) {
	roleParts := strings.Split(roleARN, ":")
	if len(roleParts) != 6 || roleParts[0] != "arn" || (roleParts[1] != "aws" && roleParts[1] != "aws-us-gov" && roleParts[1] != "aws-cn") ||
		roleParts[2] != "iam" || roleParts[3] != "" || len(roleParts[4]) != 12 || !allDigits(roleParts[4]) ||
		!strings.HasPrefix(roleParts[5], "role/") || strings.ContainsAny(roleARN, "\r\n") {
		return awsCredentials{}, errors.New("AWS web identity role ARN is invalid")
	}
	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil || len(tokenBytes) == 0 || len(tokenBytes) > 64*1024 {
		clear(tokenBytes)
		return awsCredentials{}, errors.New("AWS web identity token file is unavailable")
	}
	token := strings.TrimSpace(string(tokenBytes))
	clear(tokenBytes)
	if token == "" {
		return awsCredentials{}, errors.New("AWS web identity token is empty")
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	endpoint := "https://sts.amazonaws.com/"
	if region != "" {
		suffix := "amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			suffix = "amazonaws.com.cn"
		}
		endpoint = "https://sts." + region + "." + suffix + "/"
	}
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"},
		"RoleArn": {roleARN}, "RoleSessionName": {"rivergate-anubis"}, "WebIdentityToken": {token}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return awsCredentials{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient(&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return awsCredentials{}, errors.New("AWS web identity token exchange is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		XMLName xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
		Result  struct {
			Credentials struct {
				AccessKey string    `xml:"AccessKeyId"`
				SecretKey string    `xml:"SecretAccessKey"`
				Token     string    `xml:"SessionToken"`
				Expires   time.Time `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || xml.NewDecoder(io.LimitReader(response.Body, 128*1024)).Decode(&result) != nil ||
		result.Result.Credentials.AccessKey == "" || result.Result.Credentials.SecretKey == "" || result.Result.Credentials.Token == "" {
		return awsCredentials{}, errors.New("AWS web identity credentials are unavailable")
	}
	c := result.Result.Credentials
	return awsCredentials{AccessKey: c.AccessKey, SecretKey: c.SecretKey, SessionToken: c.Token, Expiration: c.Expires}, nil
}

func containerCredentialsURI() string {
	if full := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); full != "" {
		return full
	}
	if relative := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")); relative != "" {
		return "http://169.254.170.2" + relative
	}
	return ""
}

func containerCredentialToken() string {
	if token := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"); token != "" {
		return token
	}
	path := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 16*1024 {
		clear(data)
		return ""
	}
	defer clear(data)
	return strings.TrimSpace(string(data))
}

func fetchAWSCredentials(ctx context.Context, endpoint, token string) (awsCredentials, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && (parsed.Hostname() == "169.254.170.2" || parsed.Hostname() == "localhost"))) {
		return awsCredentials{}, errors.New("AWS container credential endpoint is invalid")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return awsCredentials{}, err
	}
	if token != "" {
		request.Header.Set("Authorization", token)
	}
	response, err := noRedirectClient(&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		return awsCredentials{}, err
	}
	defer response.Body.Close()
	var item struct {
		AccessKeyID     string
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64*1024))
	if response.StatusCode < 200 || response.StatusCode >= 300 || decoder.Decode(&item) != nil || item.AccessKeyID == "" || item.SecretAccessKey == "" {
		return awsCredentials{}, errors.New("AWS container credentials unavailable")
	}
	return awsCredentials{AccessKey: item.AccessKeyID, SecretKey: item.SecretAccessKey, SessionToken: item.Token, Expiration: item.Expiration}, nil
}

func fetchIMDSCredentials(ctx context.Context) (awsCredentials, error) {
	client := noRedirectClient(&http.Client{Timeout: 2 * time.Second})
	tokenRequest, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://169.254.169.254/latest/api/token", nil)
	if err != nil {
		return awsCredentials{}, err
	}
	tokenRequest.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	tokenResponse, err := client.Do(tokenRequest)
	if err != nil {
		return awsCredentials{}, err
	}
	tokenBytes, readErr := io.ReadAll(io.LimitReader(tokenResponse.Body, 4096))
	tokenResponse.Body.Close()
	if readErr != nil || tokenResponse.StatusCode < 200 || tokenResponse.StatusCode >= 300 {
		clear(tokenBytes)
		return awsCredentials{}, errors.New("AWS instance metadata is unavailable")
	}
	token := strings.TrimSpace(string(tokenBytes))
	clear(tokenBytes)
	roleRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://169.254.169.254/latest/meta-data/iam/security-credentials/", nil)
	roleRequest.Header.Set("X-aws-ec2-metadata-token", token)
	roleResponse, err := client.Do(roleRequest)
	if err != nil {
		return awsCredentials{}, err
	}
	roleBytes, readErr := io.ReadAll(io.LimitReader(roleResponse.Body, 4096))
	roleResponse.Body.Close()
	if readErr != nil || roleResponse.StatusCode < 200 || roleResponse.StatusCode >= 300 {
		clear(roleBytes)
		return awsCredentials{}, errors.New("AWS instance role is unavailable")
	}
	role := strings.TrimSpace(string(roleBytes))
	clear(roleBytes)
	if role == "" || strings.Contains(role, "/") || strings.Contains(role, "..") {
		return awsCredentials{}, errors.New("AWS instance role is invalid")
	}
	credentialRequest, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://169.254.169.254/latest/meta-data/iam/security-credentials/"+url.PathEscape(role), nil)
	credentialRequest.Header.Set("X-aws-ec2-metadata-token", token)
	credentialResponse, err := client.Do(credentialRequest)
	if err != nil {
		return awsCredentials{}, err
	}
	defer credentialResponse.Body.Close()
	var item struct {
		Code            string
		AccessKeyID     string
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	decoder := json.NewDecoder(io.LimitReader(credentialResponse.Body, 64*1024))
	if credentialResponse.StatusCode < 200 || credentialResponse.StatusCode >= 300 || decoder.Decode(&item) != nil || item.Code != "Success" || item.AccessKeyID == "" || item.SecretAccessKey == "" {
		return awsCredentials{}, errors.New("AWS instance credentials are unavailable")
	}
	return awsCredentials{AccessKey: item.AccessKeyID, SecretKey: item.SecretAccessKey, SessionToken: item.Token, Expiration: item.Expiration}, nil
}

func signAWSRequest(request *http.Request, payload []byte, credentials awsCredentials, region string, now time.Time) error {
	date := now.UTC().Format("20060102")
	amzDate := now.UTC().Format("20060102T150405Z")
	request.Header.Set("X-Amz-Date", amzDate)
	if credentials.SessionToken != "" {
		request.Header.Set("X-Amz-Security-Token", credentials.SessionToken)
	}
	request.Header.Set("Host", request.URL.Host)
	keys := []string{"content-type", "host", "x-amz-date", "x-amz-target"}
	if credentials.SessionToken != "" {
		keys = append(keys, "x-amz-security-token")
	}
	sort.Strings(keys)
	var canonicalHeaders strings.Builder
	for _, key := range keys {
		canonicalHeaders.WriteString(key + ":" + strings.TrimSpace(request.Header.Get(http.CanonicalHeaderKey(key))) + "\n")
	}
	signedHeaders := strings.Join(keys, ";")
	payloadHash := sha256.Sum256(payload)
	canonicalRequest := strings.Join([]string{request.Method, request.URL.EscapedPath(), request.URL.RawQuery,
		canonicalHeaders.String(), signedHeaders, hex.EncodeToString(payloadHash[:])}, "\n")
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	scope := date + "/" + region + "/kms/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	secretSeed := []byte("AWS4" + credentials.SecretKey)
	kDate := hmacSHA256(secretSeed, date)
	clear(secretSeed)
	kRegion := hmacSHA256(kDate, region)
	clear(kDate)
	kService := hmacSHA256(kRegion, "kms")
	clear(kRegion)
	kSigning := hmacSHA256(kService, "aws4_request")
	clear(kService)
	signatureBytes := hmacSHA256(kSigning, stringToSign)
	clear(kSigning)
	signature := hex.EncodeToString(signatureBytes)
	clear(signatureBytes)
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+credentials.AccessKey+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
	return nil
}

func hmacSHA256(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

type googleKMS struct{ client *http.Client }

type googleServiceAccountTokenSource struct {
	clientEmail string
	tokenURI    string
	privateKey  *rsa.PrivateKey
}

func googleTokenSource(_ context.Context) (oauth2.TokenSource, error) {
	if path := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 || len(data) > 1<<20 {
			clear(data)
			return nil, errors.New("Google application credentials file is unavailable")
		}
		defer clear(data)
		var credentials struct {
			Type        string `json:"type"`
			ClientEmail string `json:"client_email"`
			PrivateKey  string `json:"private_key"`
			TokenURI    string `json:"token_uri"`
		}
		if json.Unmarshal(data, &credentials) != nil || credentials.Type != "service_account" ||
			credentials.ClientEmail == "" || credentials.PrivateKey == "" {
			return nil, errors.New("Google application credentials must be a service account key or use metadata credentials")
		}
		if credentials.TokenURI == "" {
			credentials.TokenURI = "https://oauth2.googleapis.com/token"
		}
		u, err := url.Parse(credentials.TokenURI)
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "oauth2.googleapis.com") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("Google token endpoint is invalid")
		}
		privateKeyPEM := []byte(credentials.PrivateKey)
		block, _ := pem.Decode(privateKeyPEM)
		clear(privateKeyPEM)
		credentials.PrivateKey = ""
		if block == nil {
			return nil, errors.New("Google service account key is invalid")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		}
		clear(block.Bytes)
		privateKey, ok := parsed.(*rsa.PrivateKey)
		if err != nil || !ok || privateKey.Validate() != nil {
			return nil, errors.New("Google service account key is invalid")
		}
		return oauth2.ReuseTokenSource(nil, googleServiceAccountTokenSource{clientEmail: credentials.ClientEmail,
			tokenURI: credentials.TokenURI, privateKey: privateKey}), nil
	}
	return oauth2.ReuseTokenSource(nil, googleMetadataTokenSource{}), nil
}

func (s googleServiceAccountTokenSource) Token() (*oauth2.Token, error) {
	now := time.Now().UTC()
	claims := map[string]any{"iss": s.clientEmail, "scope": "https://www.googleapis.com/auth/cloudkms",
		"aud": s.tokenURI, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	body, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, digest[:])
	clear(header)
	clear(body)
	if err != nil {
		return nil, errors.New("sign Google service account token request")
	}
	assertion := unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
	clear(signature)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	clear([]byte(assertion))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("create Google token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient(&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return nil, errors.New("Google token endpoint is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&result) != nil || result.AccessToken == "" || result.ExpiresIn < 1 {
		return nil, errors.New("Google token request failed")
	}
	return &oauth2.Token{AccessToken: result.AccessToken, TokenType: result.TokenType, Expiry: time.Now().Add(time.Duration(result.ExpiresIn) * time.Second)}, nil
}

type googleMetadataTokenSource struct{}

func (googleMetadataTokenSource) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := noRedirectClient(&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		return nil, errors.New("Google workload metadata is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&result) != nil || result.AccessToken == "" || result.ExpiresIn < 1 {
		return nil, errors.New("Google workload token is unavailable")
	}
	return &oauth2.Token{AccessToken: result.AccessToken, TokenType: result.TokenType, Expiry: time.Now().Add(time.Duration(result.ExpiresIn) * time.Second)}, nil
}

func (g *googleKMS) Encrypt(ctx context.Context, keyResource string, plaintext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	aad, err := cloudAAD(wrap)
	if err != nil {
		return nil, errors.New("invalid Google KMS key context")
	}
	result, err := g.call(ctx, keyResource, "encrypt", map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plaintext), "additionalAuthenticatedData": base64.StdEncoding.EncodeToString(aad)})
	if err != nil {
		return nil, err
	}
	var response struct {
		Ciphertext string `json:"ciphertext"`
	}
	if json.Unmarshal(result, &response) != nil || response.Ciphertext == "" {
		return nil, errors.New("Google KMS returned an invalid encrypt response")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(response.Ciphertext)
	if err != nil || len(ciphertext) > 64*1024 {
		return nil, errors.New("Google KMS returned invalid ciphertext")
	}
	return ciphertext, nil
}

func (g *googleKMS) Decrypt(ctx context.Context, keyResource string, ciphertext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	aad, err := cloudAAD(wrap)
	if err != nil {
		return nil, errors.New("invalid Google KMS key context")
	}
	result, err := g.call(ctx, keyResource, "decrypt", map[string]string{"ciphertext": base64.StdEncoding.EncodeToString(ciphertext), "additionalAuthenticatedData": base64.StdEncoding.EncodeToString(aad)})
	if err != nil {
		return nil, err
	}
	var response struct {
		Plaintext string `json:"plaintext"`
	}
	if json.Unmarshal(result, &response) != nil || response.Plaintext == "" {
		return nil, errors.New("Google KMS returned an invalid decrypt response")
	}
	plain, err := base64.StdEncoding.DecodeString(response.Plaintext)
	if err != nil || len(plain) != cryptography.AES256KeySize {
		clear(plain)
		return nil, errors.New("Google KMS returned invalid key material")
	}
	return plain, nil
}

func (g *googleKMS) call(ctx context.Context, keyResource, operation string, body any) ([]byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, errors.New("encode Google KMS request")
	}
	defer clear(encoded)
	endpoint := "https://cloudkms.googleapis.com/v1/" + keyResource + ":" + operation
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, errors.New("create Google KMS request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := g.client.Do(request)
	if err != nil {
		return nil, errors.New("Google Cloud KMS is unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxCloudResponse+1))
	if err != nil || len(data) > maxCloudResponse {
		clear(data)
		return nil, errors.New("Google KMS response is invalid")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		clear(data)
		return nil, errors.New("Google KMS operation failed")
	}
	return data, nil
}

type azureKeyVault struct{ client *http.Client }

func (a *azureKeyVault) Encrypt(ctx context.Context, keyURI string, plaintext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	wrappedPayload, err := azureWrappedPayload(plaintext, wrap)
	if err != nil {
		return nil, err
	}
	defer clear(wrappedPayload)
	result, err := a.call(ctx, keyURI, "wrapKey", map[string]string{"alg": "RSA-OAEP-256", "value": base64.RawURLEncoding.EncodeToString(wrappedPayload)})
	if err != nil {
		return nil, err
	}
	var response struct {
		Value string `json:"value"`
		Kid   string `json:"kid"`
	}
	if json.Unmarshal(result, &response) != nil || response.Value == "" || !sameKeyURI(response.Kid, keyURI) {
		return nil, errors.New("Azure Key Vault returned an invalid wrap response")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(response.Value)
	if err != nil || len(ciphertext) > 64*1024 {
		return nil, errors.New("Azure Key Vault returned invalid ciphertext")
	}
	return ciphertext, nil
}

func (a *azureKeyVault) Decrypt(ctx context.Context, keyURI string, ciphertext []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	result, err := a.call(ctx, keyURI, "unwrapKey", map[string]string{"alg": "RSA-OAEP-256", "value": base64.RawURLEncoding.EncodeToString(ciphertext)})
	if err != nil {
		return nil, err
	}
	var response struct {
		Value string `json:"value"`
		Kid   string `json:"kid"`
	}
	if json.Unmarshal(result, &response) != nil || response.Value == "" || !sameKeyURI(response.Kid, keyURI) {
		return nil, errors.New("Azure Key Vault returned an invalid unwrap response")
	}
	payload, err := base64.RawURLEncoding.DecodeString(response.Value)
	if err != nil || len(payload) != 4+32+cryptography.AES256KeySize {
		clear(payload)
		return nil, errors.New("Azure Key Vault returned invalid key material")
	}
	aad, err := cloudAAD(wrap)
	if err != nil {
		clear(payload)
		return nil, errors.New("invalid Azure Key Vault key context")
	}
	digest := sha256.Sum256(aad)
	if !bytes.Equal(payload[:4], []byte("RGK1")) || !hmac.Equal(payload[4:36], digest[:]) {
		clear(payload)
		return nil, errors.New("Azure Key Vault key context does not match")
	}
	child := append([]byte(nil), payload[36:]...)
	clear(payload)
	return child, nil
}

func azureWrappedPayload(child []byte, wrap cryptography.KeyWrapContext) ([]byte, error) {
	if len(child) != cryptography.AES256KeySize {
		return nil, errors.New("Azure Key Vault only wraps 256-bit child keys")
	}
	aad, err := cloudAAD(wrap)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(aad)
	result := make([]byte, 0, 4+len(digest)+len(child))
	result = append(result, []byte("RGK1")...)
	result = append(result, digest[:]...)
	result = append(result, child...)
	return result, nil
}

func (a *azureKeyVault) call(ctx context.Context, keyURI, operation string, body any) ([]byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, errors.New("encode Azure Key Vault request")
	}
	defer clear(encoded)
	endpoint := strings.TrimRight(keyURI, "/") + "/" + operation + "?api-version=7.4"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, errors.New("create Azure Key Vault request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return nil, errors.New("Azure Key Vault is unavailable")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxCloudResponse+1))
	if err != nil || len(data) > maxCloudResponse {
		clear(data)
		return nil, errors.New("Azure Key Vault response is invalid")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		clear(data)
		return nil, errors.New("Azure Key Vault operation failed")
	}
	return data, nil
}

type azureManagedIdentitySource struct{ clientID string }

func (s azureManagedIdentitySource) Token() (*oauth2.Token, error) {
	query := url.Values{"api-version": {"2018-02-01"}, "resource": {"https://vault.azure.net"}}
	if s.clientID != "" {
		query.Set("client_id", s.clientID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	endpoint := strings.TrimSpace(os.Getenv("IDENTITY_ENDPOINT"))
	headerName, headerValue := "Metadata", "true"
	if endpoint != "" {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return nil, errors.New("Azure managed identity endpoint is invalid")
		}
		ip := net.ParseIP(parsed.Hostname())
		localHost := strings.EqualFold(parsed.Hostname(), "localhost") || (ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast()))
		if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Scheme != "http" || !localHost {
			return nil, errors.New("Azure managed identity endpoint is invalid")
		}
		query.Set("api-version", "2019-08-01")
		headerName, headerValue = "X-IDENTITY-HEADER", os.Getenv("IDENTITY_HEADER")
		if headerValue == "" {
			return nil, errors.New("Azure managed identity header is unavailable")
		}
	} else {
		endpoint = "http://169.254.169.254/metadata/identity/oauth2/token"
	}
	separator := "?"
	if strings.Contains(endpoint, "?") {
		separator = "&"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+separator+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set(headerName, headerValue)
	response, err := noRedirectClient(&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var data struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   string `json:"expires_in"`
		ExpiresOn   string `json:"expires_on"`
		TokenType   string `json:"token_type"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&data) != nil || data.AccessToken == "" {
		return nil, errors.New("Azure managed identity token is unavailable")
	}
	expiry := time.Now().Add(50 * time.Minute)
	if seconds, err := strconv.Atoi(data.ExpiresIn); err == nil && seconds > 0 {
		expiry = time.Now().Add(time.Duration(seconds) * time.Second)
	} else if unix, err := strconv.ParseInt(data.ExpiresOn, 10, 64); err == nil {
		expiry = time.Unix(unix, 0)
	}
	return &oauth2.Token{AccessToken: data.AccessToken, TokenType: "Bearer", Expiry: expiry}, nil
}

func azureTokenSource(_ context.Context) (oauth2.TokenSource, error) {
	clientID := os.Getenv("AZURE_CLIENT_ID")
	tenant := os.Getenv("AZURE_TENANT_ID")
	secret := os.Getenv("AZURE_CLIENT_SECRET")
	if clientID != "" && tenant != "" && os.Getenv("AZURE_FEDERATED_TOKEN_FILE") != "" {
		return oauth2.ReuseTokenSource(nil, azureFederatedTokenSource{clientID: clientID, tenant: tenant,
			tokenFile: os.Getenv("AZURE_FEDERATED_TOKEN_FILE")}), nil
	}
	if clientID != "" && tenant != "" && secret != "" {
		return oauth2.ReuseTokenSource(nil, azureClientSecretTokenSource{clientID: clientID, tenant: tenant, secret: secret}), nil
	}
	return oauth2.ReuseTokenSource(nil, azureManagedIdentitySource{clientID: clientID}), nil
}

type azureClientSecretTokenSource struct {
	clientID string
	tenant   string
	secret   string
}

func (s azureClientSecretTokenSource) Token() (*oauth2.Token, error) {
	tokenURL := "https://login.microsoftonline.com/" + url.PathEscape(s.tenant) + "/oauth2/v2.0/token"
	form := url.Values{"client_id": {s.clientID}, "client_secret": {s.secret},
		"scope": {"https://vault.azure.net/.default"}, "grant_type": {"client_credentials"}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("create Azure client credential token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient(&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return nil, errors.New("Azure token endpoint is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   string `json:"expires_in"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&result) != nil || result.AccessToken == "" {
		return nil, errors.New("Azure client credential token request failed")
	}
	seconds, err := strconv.Atoi(result.ExpiresIn)
	if err != nil || seconds < 1 {
		seconds = 3600
	}
	return &oauth2.Token{AccessToken: result.AccessToken, TokenType: result.TokenType, Expiry: time.Now().Add(time.Duration(seconds) * time.Second)}, nil
}

type azureFederatedTokenSource struct {
	clientID  string
	tenant    string
	tokenFile string
}

func (s azureFederatedTokenSource) Token() (*oauth2.Token, error) {
	assertionBytes, err := os.ReadFile(s.tokenFile)
	if err != nil || len(assertionBytes) == 0 || len(assertionBytes) > 64*1024 {
		clear(assertionBytes)
		return nil, errors.New("Azure federated token file is unavailable")
	}
	assertion := strings.TrimSpace(string(assertionBytes))
	clear(assertionBytes)
	tokenURL := "https://login.microsoftonline.com/" + url.PathEscape(s.tenant) + "/oauth2/v2.0/token"
	form := url.Values{"client_id": {s.clientID}, "scope": {"https://vault.azure.net/.default"},
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion}}
	request, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	clear([]byte(assertion))
	if err != nil {
		return nil, errors.New("create Azure federated token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := noRedirectClient(&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return nil, errors.New("Azure token endpoint is unavailable")
	}
	defer response.Body.Close()
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   string `json:"expires_in"`
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&result) != nil || result.AccessToken == "" {
		return nil, errors.New("Azure federated token request failed")
	}
	seconds, err := strconv.Atoi(result.ExpiresIn)
	if err != nil || seconds < 1 {
		seconds = 3600
	}
	return &oauth2.Token{AccessToken: result.AccessToken, TokenType: result.TokenType, Expiry: time.Now().Add(time.Duration(seconds) * time.Second)}, nil
}

func noRedirectClient(client *http.Client) *http.Client {
	copy := *client
	copy.CheckRedirect = rejectRedirect
	return &copy
}
func rejectRedirect(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

func validAWSRegion(region string) bool {
	if len(region) < 5 || len(region) > 32 {
		return false
	}
	for _, r := range region {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return false
		}
	}
	return true
}

func validAWSKMSKeyARN(value, region string) bool {
	if !validAWSRegion(region) {
		return false
	}
	parts := strings.Split(value, ":")
	if len(parts) != 6 || parts[0] != "arn" || (parts[1] != "aws" && parts[1] != "aws-us-gov" && parts[1] != "aws-cn") ||
		parts[2] != "kms" || parts[3] != region || len(parts[4]) != 12 || !allDigits(parts[4]) || !strings.HasPrefix(parts[5], "key/") {
		return false
	}
	return len(strings.TrimPrefix(parts[5], "key/")) >= 16 && !strings.ContainsAny(parts[5], "?#\r\n")
}

func allDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}

func validGCPKeyID(value string) bool {
	parts := strings.Split(value, "/")
	return len(parts) == 8 && parts[0] == "projects" && cloudResourcePart.MatchString(parts[1]) && parts[2] == "locations" && cloudResourcePart.MatchString(parts[3]) && parts[4] == "keyRings" && cloudResourcePart.MatchString(parts[5]) && parts[6] == "cryptoKeys" && cloudResourcePart.MatchString(parts[7])
}
func validAzureKeyURI(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(strings.ToLower(u.Hostname()), ".vault.azure.net") {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	return len(parts) == 3 && parts[0] == "keys" && cloudResourcePart.MatchString(parts[1]) && cloudResourcePart.MatchString(parts[2])
}
func sameKeyURI(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
}

var _ Provider = (*CloudKeyProvider)(nil)

// Prevent accidental exposure of cloud auth or key references in diagnostics.
func (*CloudKeyProvider) String() string   { return "<external cloud KMS provider redacted>" }
func (*CloudKeyProvider) GoString() string { return "<external cloud KMS provider redacted>" }
