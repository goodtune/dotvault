package vault

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/goodtune/dotvault/internal/observability"
	vaultapi "github.com/hashicorp/vault/api"
)

// Config holds Vault connection settings.
type Config struct {
	Address       string
	Token         string
	CACert        string
	TLSSkipVerify bool
	// ClientCert, when non-nil, is presented during the TLS handshake. It is
	// used by the cert auth method (mtls / mtls+tpm): the certificate's
	// private key may be a hardware-backed crypto.Signer, so GetClientCertificate
	// invokes it lazily per handshake rather than holding key bytes.
	ClientCert *tls.Certificate
}

// Secret represents a KVv2 secret with its data and version metadata.
type Secret struct {
	Data    map[string]any
	Version int

	// CreatedTime is when the current version was written. It is the
	// closest thing KVv2 offers to a modification time, and is what the
	// FUSE filesystem reports as a file's mtime so `ls -l` and `make`-style
	// staleness checks see something meaningful. Zero when the server
	// returned no version metadata.
	CreatedTime time.Time

	// CustomMetadata is the secret's custom_metadata as the data read itself
	// returned it. A caller that must decide something about the data on the
	// strength of the metadata (is this login for that site?) reads both
	// from one response this way, rather than from two requests another
	// writer could land between. Nil when the secret has none.
	CustomMetadata map[string]string
}

// Client wraps the Vault API client.
type Client struct {
	raw *vaultapi.Client
	// cfg is the connection configuration the client was built from. Retained
	// so CreateChildTokenFor can spin up an isolated sibling client (same
	// address/TLS, a different token) without mutating this one.
	cfg Config
}

// NewClient creates a new Vault API client.
func NewClient(cfg Config) (*Client, error) {
	vaultCfg := vaultapi.DefaultConfig()
	vaultCfg.Address = cfg.Address

	if cfg.CACert != "" {
		tlsCfg := &vaultapi.TLSConfig{CACert: cfg.CACert}
		if err := vaultCfg.ConfigureTLS(tlsCfg); err != nil {
			return nil, fmt.Errorf("configure TLS: %w", err)
		}
	}
	if cfg.TLSSkipVerify {
		tlsCfg := &vaultapi.TLSConfig{Insecure: true}
		if err := vaultCfg.ConfigureTLS(tlsCfg); err != nil {
			return nil, fmt.Errorf("configure TLS skip verify: %w", err)
		}
	}

	if cfg.ClientCert != nil {
		transport, ok := vaultCfg.HttpClient.Transport.(*http.Transport)
		if !ok {
			return nil, fmt.Errorf("configure client certificate: unexpected transport %T", vaultCfg.HttpClient.Transport)
		}
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		cert := cfg.ClientCert
		transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert, nil
		}
	}

	client, err := vaultapi.NewClient(vaultCfg)
	if err != nil {
		return nil, fmt.Errorf("create vault client: %w", err)
	}

	// vaultapi.NewClient silently adopts VAULT_TOKEN from the environment.
	// dotvault's token resolution honours DOTVAULT_TOKEN instead (so a
	// concurrent `vault` CLI session's environment never leaks into the
	// daemon or any external consumer of the client facade), so the token
	// is set unconditionally — an empty cfg.Token clears the SDK's pickup.
	client.SetToken(cfg.Token)

	return &Client{raw: client, cfg: cfg}, nil
}

// Raw returns the underlying Vault API client for direct access.
func (c *Client) Raw() *vaultapi.Client {
	return c.raw
}

// SetToken sets the auth token on the client.
func (c *Client) SetToken(token string) {
	c.raw.SetToken(token)
}

// Token returns the current auth token.
func (c *Client) Token() string {
	return c.raw.Token()
}

// ReadKVv2 reads a KVv2 secret at the given mount and path.
// Returns nil (not error) if the secret doesn't exist.
func (c *Client) ReadKVv2(ctx context.Context, mount, path string) (*Secret, error) {
	secret, err := c.raw.KVv2(mount).Get(ctx, path)
	if err != nil {
		// Check for 404 — secret doesn't exist
		if isNotFound(err) || errors.Is(err, vaultapi.ErrSecretNotFound) {
			observability.RecordVaultCall(ctx, "read", "not_found")
			return nil, nil
		}
		observability.RecordVaultCall(ctx, "read", classifyVaultErr(err))
		return nil, fmt.Errorf("read kv %s/%s: %w", mount, path, err)
	}
	// A nil secret without an error is the KVv2 client's
	// soft-not-found response — the upstream call did not 404 but
	// nothing exists at the path either. Count it under not_found so
	// the metric reflects "we tried and got nothing" rather than
	// inflating the ok bucket.
	if secret == nil {
		observability.RecordVaultCall(ctx, "read", "not_found")
		return nil, nil
	}
	observability.RecordVaultCall(ctx, "read", "ok")

	version := 0
	var created time.Time
	if secret.VersionMetadata != nil {
		version = secret.VersionMetadata.Version
		created = secret.VersionMetadata.CreatedTime
	}

	var custom map[string]string
	for k, v := range secret.CustomMetadata {
		if str, ok := v.(string); ok {
			if custom == nil {
				custom = make(map[string]string, len(secret.CustomMetadata))
			}
			custom[k] = str
		}
	}

	return &Secret{
		Data:           secret.Data,
		Version:        version,
		CreatedTime:    created,
		CustomMetadata: custom,
	}, nil
}

// ListKVv2 lists keys under the given path in a KVv2 mount.
func (c *Client) ListKVv2(ctx context.Context, mount, path string) ([]string, error) {
	secret, err := c.raw.Logical().ListWithContext(ctx, fmt.Sprintf("%s/metadata/%s", mount, path))
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list kv %s/%s: %w", mount, path, err)
	}
	if secret == nil {
		return nil, nil
	}

	keysRaw, ok := secret.Data["keys"]
	if !ok {
		return nil, nil
	}

	keysSlice, ok := keysRaw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected keys type: %T", keysRaw)
	}

	keys := make([]string, len(keysSlice))
	for i, k := range keysSlice {
		keys[i] = fmt.Sprintf("%v", k)
	}
	return keys, nil
}

// EnableKVv2 enables a KVv2 secrets engine at the given path.
// Used for testing. Returns an error if it already exists (non-fatal).
func (c *Client) EnableKVv2(ctx context.Context, path string) error {
	err := c.raw.Sys().MountWithContext(ctx, path, &vaultapi.MountInput{
		Type: "kv",
		Options: map[string]string{
			"version": "2",
		},
	})
	if err != nil {
		return fmt.Errorf("enable kv-v2 at %s: %w", path, err)
	}
	return nil
}

// WriteKVv2 writes data to a KVv2 secret unconditionally, overwriting
// whatever is there.
//
// It is the right call for a single-writer path — the enrolment engines and
// their refresh/watch loops own their secrets outright, and the FUSE mount's
// write is the user's own shell. Anywhere a *second* writer is possible, and
// especially anywhere a human is looking at a stale copy, use WriteKVv2CAS
// instead: this one cannot tell that it clobbered anything.
func (c *Client) WriteKVv2(ctx context.Context, mount, path string, data map[string]any) error {
	_, err := c.PutKVv2(ctx, mount, path, data)
	return err
}

// PutKVv2 is WriteKVv2 that also reports the KVv2 version the write created,
// for a caller that announces the change to others (see internal/events).
// The version is 0 if Vault's response omitted it.
func (c *Client) PutKVv2(ctx context.Context, mount, path string, data map[string]any) (int, error) {
	s, err := c.raw.KVv2(mount).Put(ctx, path, data)
	if err != nil {
		observability.RecordVaultCall(ctx, "write", classifyVaultErr(err))
		return 0, fmt.Errorf("write kv %s/%s: %w", mount, path, err)
	}
	observability.RecordVaultCall(ctx, "write", "ok")
	if s == nil || s.VersionMetadata == nil {
		return 0, nil
	}
	return s.VersionMetadata.Version, nil
}

// ErrCASMismatch reports a check-and-set write refused because the secret had
// moved on since the caller read it. It is a distinct sentinel because it is
// not a failure so much as an answer: somebody else wrote first, and the
// caller has to re-read before it can decide what its change still means.
var ErrCASMismatch = errors.New("the secret was modified by someone else")

// WriteKVv2CAS writes data only if the secret is still at version cas, and
// reports ErrCASMismatch when it is not. cas == 0 additionally means "only if
// this secret does not exist", which is KVv2's own spelling of a create.
//
// This is what lets the web editor promise it will not clobber a concurrent
// change. A read-then-write with an existence probe cannot: the window
// between the two is exactly where the other writer lands, and the losing
// change disappears with nothing to show for it. Vault settles it server-side
// instead, so the race has one outcome rather than two.
func (c *Client) WriteKVv2CAS(ctx context.Context, mount, path string, data map[string]any, cas int) error {
	_, err := c.raw.KVv2(mount).Put(ctx, path, data, vaultapi.WithCheckAndSet(cas))
	if err != nil {
		if isCASMismatch(err) {
			observability.RecordVaultCall(ctx, "write", "cas_mismatch")
			return fmt.Errorf("write kv %s/%s: %w", mount, path, ErrCASMismatch)
		}
		observability.RecordVaultCall(ctx, "write", classifyVaultErr(err))
		return fmt.Errorf("write kv %s/%s: %w", mount, path, err)
	}
	observability.RecordVaultCall(ctx, "write", "ok")
	return nil
}

// isCASMismatch recognises Vault's refusal of a check-and-set write.
//
// Matched on the response body rather than the status alone: Vault answers a
// CAS failure with 400, the same status a malformed request gets, so the
// status by itself would turn a client bug into "somebody else edited this"
// and send the user round a retry loop that could never succeed.
func isCASMismatch(err error) bool {
	var respErr *vaultapi.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, e := range respErr.Errors {
		if strings.Contains(e, "check-and-set parameter did not match") {
			return true
		}
	}
	return false
}

// DeleteKVv2 deletes all versions of a KVv2 secret (the full metadata
// record, not just a soft-delete of the latest version). Used by the
// refresh manager when the upstream credential has been permanently
// revoked and the local state needs to be wiped so the user can re-enrol.
func (c *Client) DeleteKVv2(ctx context.Context, mount, path string) error {
	if err := c.raw.KVv2(mount).DeleteMetadata(ctx, path); err != nil {
		// A not-found metadata entry is fine (race with another cleanup).
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete kv %s/%s: %w", mount, path, err)
	}
	return nil
}

// LookupSelf returns the current token's metadata, or an error if invalid.
func (c *Client) LookupSelf(ctx context.Context) (*vaultapi.Secret, error) {
	secret, err := c.raw.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		observability.RecordVaultCall(ctx, "lookup_self", classifyVaultErr(err))
		return nil, fmt.Errorf("token lookup-self: %w", err)
	}
	observability.RecordVaultCall(ctx, "lookup_self", "ok")
	return secret, nil
}

// withToken returns a client that shares this one's connection — the same
// http.Client, so the same TLS settings, client certificate and connection
// pool, and the same headers (namespace included) — but authenticates with
// token. Unlike NewSibling it builds no transport, so it is cheap enough to
// use for a single call. The receiver's token is not touched.
func (c *Client) withToken(token string) (*Client, error) {
	if token == "" {
		return nil, errors.New("vault: no token for a token-bound call")
	}
	raw, err := c.raw.CloneWithHeaders()
	if err != nil {
		return nil, fmt.Errorf("clone vault client: %w", err)
	}
	raw.SetToken(token)
	return &Client{raw: raw, cfg: c.cfg}, nil
}

// LookupSelfWithToken is LookupSelf presented with token instead of the
// client's current one. A caller that read the token once uses it so every
// call of one operation is made under the same token, whatever another
// goroutine installs on the shared client meanwhile.
func (c *Client) LookupSelfWithToken(ctx context.Context, token string) (*vaultapi.Secret, error) {
	b, err := c.withToken(token)
	if err != nil {
		return nil, err
	}
	return b.LookupSelf(ctx)
}

// RenewSelf renews the current token.
func (c *Client) RenewSelf(ctx context.Context, increment int) (*vaultapi.Secret, error) {
	secret, err := c.raw.Auth().Token().RenewSelfWithContext(ctx, increment)
	if err != nil {
		observability.RecordVaultCall(ctx, "renew_self", classifyVaultErr(err))
		return nil, fmt.Errorf("token renew-self: %w", err)
	}
	observability.RecordVaultCall(ctx, "renew_self", "ok")
	return secret, nil
}

// CreateChildToken mints a child of the currently-set token, restricted to the
// given policies and (optionally) without the implicit `default` policy. It is
// the least-privilege downscoping primitive: a freshly-minted login token
// carries every policy the auth role granted, and exchanging it for a narrower
// child shrinks the blast radius of a leaked cached token. Vault enforces that
// the requested policies are a subset of the parent token's own policies, so
// this can only ever drop privilege, never escalate it.
//
// The child is renewable so the lifecycle manager can keep it alive; its TTL is
// the Vault default for the parent (no explicit ttl is requested). A DisplayName
// of "dotvault" is set so the downscoped tokens are recognisable in Vault's
// audit log.
//
// meta, when non-empty, is set as the child's token metadata. Vault does not
// inherit a parent's meta onto a child, and the child is the token dotvault
// actually works with, so a caller that wants identity (meta.username) to
// survive the downscope passes the parent's meta here.
func (c *Client) CreateChildToken(ctx context.Context, policies []string, noDefaultPolicy bool, meta map[string]string) (string, error) {
	renewable := true
	req := &vaultapi.TokenCreateRequest{
		Policies:        policies,
		NoDefaultPolicy: noDefaultPolicy,
		Renewable:       &renewable,
		DisplayName:     "dotvault",
		Metadata:        meta,
	}
	secret, err := c.raw.Auth().Token().CreateWithContext(ctx, req)
	if err != nil {
		observability.RecordVaultCall(ctx, "create_child_token", classifyVaultErr(err))
		return "", fmt.Errorf("create downscoped child token: %w", err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", fmt.Errorf("no token in child token create response")
	}
	observability.RecordVaultCall(ctx, "create_child_token", "ok")
	return secret.Auth.ClientToken, nil
}

// NewSibling builds an isolated client that shares this client's connection
// settings (address, CA, TLS-skip, and the client certificate) but carries the
// given token instead of this client's. It is the seam for operations that must
// run under a different token without disturbing the shared client: the
// least-privilege downscope mint (CreateChildTokenFor) and the mTLS bootstrap
// login both use it so a broad token is never installed on the shared,
// web-exposed client.
//
// The client certificate is carried so that on a Vault listener configured to
// require a client cert on every request, the sibling's calls still present it.
func (c *Client) NewSibling(token string) (*Client, error) {
	return NewClient(Config{
		Address:       c.cfg.Address,
		CACert:        c.cfg.CACert,
		TLSSkipVerify: c.cfg.TLSSkipVerify,
		ClientCert:    c.cfg.ClientCert,
		Token:         token,
	})
}

// TokenMeta extracts the token metadata (data.meta) from a lookup-self style
// response as strings. Non-string values are skipped, and it is nil-safe: a nil
// secret, absent data or absent/empty meta all yield nil.
func TokenMeta(secret *vaultapi.Secret) map[string]string {
	if secret == nil || secret.Data == nil {
		return nil
	}
	raw, ok := secret.Data["meta"].(map[string]any)
	if !ok {
		return nil
	}
	var meta map[string]string
	for k, v := range raw {
		if sv, ok := v.(string); ok {
			if meta == nil {
				meta = make(map[string]string, len(raw))
			}
			meta[k] = sv
		}
	}
	return meta
}

// CreateChildTokenFor mints a child of parentToken without disturbing the
// receiver's own token. It builds an isolated sibling client (NewSibling: same
// address/TLS/client-cert, parentToken as the auth token) and creates the child
// there.
//
// This isolation is load-bearing for the downscope flow: minting on the shared
// client would require installing the broad parent token on it first, and a
// failure mid-mint (or a concurrent reader on the web server) could then
// observe — or persist — that broad token. The sibling carries the client
// certificate too, so on an mTLS deployment that requires a client cert on
// every Vault request the auth/token/create call still succeeds.
//
// The child carries the parent's identity metadata — exactly the
// childMetaKeys entries, username and common_name, which is what
// {{.token_username}} reads — taken from a lookup-self on the same sibling and
// passed to CreateChildToken. Nothing else from the parent's meta is copied: a
// least-privilege token should carry no more than the one feature that needs
// it reads. The read is best effort: a failure, or a parent with neither key,
// mints the child without meta and logs at DEBUG (once per downscope), since
// refusing a least-privilege downscope over a metadata read would trade a
// security property for a convenience. Only the mint itself fails closed.
func (c *Client) CreateChildTokenFor(ctx context.Context, parentToken string, policies []string, noDefaultPolicy bool) (string, error) {
	sibling, err := c.NewSibling(parentToken)
	if err != nil {
		return "", fmt.Errorf("build downscope client: %w", err)
	}
	var meta map[string]string
	if parent, lerr := sibling.LookupSelf(ctx); lerr != nil {
		slog.Debug("could not read parent token metadata; minting downscoped token without it", "error", lerr)
	} else if meta = childMeta(TokenMeta(parent)); meta == nil {
		slog.Debug("parent token has no identity metadata; minting downscoped token without it")
	}
	return sibling.CreateChildToken(ctx, policies, noDefaultPolicy, meta)
}

// childMetaKeys are the parent token metadata keys a downscoped child
// inherits: the two the client certificate's {{.token_username}} reads
// (meta.username, else meta.common_name, which the cert auth method sets).
var childMetaKeys = []string{"username", "common_name"}

// childMeta narrows parent to childMetaKeys, returning nil when none is
// present so the child is minted with no meta at all.
func childMeta(parent map[string]string) map[string]string {
	var out map[string]string
	for _, k := range childMetaKeys {
		if v, ok := parent[k]; ok && v != "" {
			if out == nil {
				out = make(map[string]string, len(childMetaKeys))
			}
			out[k] = v
		}
	}
	return out
}

// ServerHealth returns the Vault server health status.
func (c *Client) ServerHealth(ctx context.Context) (*HealthResponse, error) {
	resp, err := c.raw.Sys().HealthWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("vault health check: %w", err)
	}
	return &HealthResponse{
		Version:     resp.Version,
		Enterprise:  resp.Enterprise,
		ClusterName: resp.ClusterName,
	}, nil
}

// HealthResponse contains selected fields from the Vault health endpoint.
type HealthResponse struct {
	Version     string
	Enterprise  bool
	ClusterName string
}

// MFAMethod describes an MFA method required for authentication.
type MFAMethod struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	UsesPasscode bool   `json:"uses_passcode"`
}

// LoginResult holds the outcome of an LDAP login attempt.
type LoginResult struct {
	Token        string
	MFARequired  bool
	MFARequestID string
	MFAMethods   []MFAMethod
}

// LoginLDAP authenticates via LDAP and detects if MFA is required.
func (c *Client) LoginLDAP(ctx context.Context, mount, username, password string) (*LoginResult, error) {
	data := map[string]interface{}{
		"password": password,
	}
	secret, err := c.raw.Logical().WriteWithContext(ctx,
		fmt.Sprintf("auth/%s/login/%s", mount, username), data)
	if err != nil {
		return nil, fmt.Errorf("LDAP login: %w", err)
	}
	if secret == nil || secret.Auth == nil {
		return nil, fmt.Errorf("no auth data in LDAP response")
	}

	// If we got a token directly, no MFA needed.
	if secret.Auth.ClientToken != "" {
		return &LoginResult{Token: secret.Auth.ClientToken}, nil
	}

	// MFA required — extract methods from constraints.
	mfaReq := secret.Auth.MFARequirement
	if mfaReq == nil {
		return nil, fmt.Errorf("no token and no MFA requirement in LDAP response")
	}

	var methods []MFAMethod
	for _, constraint := range mfaReq.MFAConstraints {
		for _, m := range constraint.Any {
			methods = append(methods, MFAMethod{
				ID:           m.ID,
				Type:         m.Type,
				UsesPasscode: m.UsesPasscode,
			})
		}
	}

	// Sort methods so passcode-capable (TOTP) come first, then by ID for
	// determinism. This ensures MFAMethods[0] is the preferred method.
	sort.Slice(methods, func(i, j int) bool {
		if methods[i].UsesPasscode != methods[j].UsesPasscode {
			return methods[i].UsesPasscode
		}
		return methods[i].ID < methods[j].ID
	})

	return &LoginResult{
		MFARequired:  true,
		MFARequestID: mfaReq.MFARequestID,
		MFAMethods:   methods,
	}, nil
}

// ValidateMFA validates an MFA challenge. For push methods (Duo), pass an
// empty passcode — the call blocks until the user approves or the context
// is cancelled. For TOTP, pass the user-provided code. Returns the
// authenticated client token on success.
func (c *Client) ValidateMFA(ctx context.Context, mfaRequestID, methodID, passcode string) (string, error) {
	payload := map[string]interface{}{
		methodID: []string{passcode},
	}
	secret, err := c.raw.Sys().MFAValidateWithContext(ctx, mfaRequestID, payload)
	if err != nil {
		return "", fmt.Errorf("MFA validate: %w", err)
	}
	if secret == nil || secret.Auth == nil || secret.Auth.ClientToken == "" {
		return "", fmt.Errorf("no token in MFA validate response")
	}
	return secret.Auth.ClientToken, nil
}

func isNotFound(err error) bool {
	if respErr, ok := err.(*vaultapi.ResponseError); ok {
		return respErr.StatusCode == 404
	}
	return false
}

// classifyVaultErr collapses a vault API error onto a small set of
// status labels suitable for an OTel attribute. The vocabulary is
// closed and matches the values actually returned below:
// "ok", "denied", "not_found", "throttled", "server_error",
// "client_error", "unreachable". Full error strings (which can
// include paths or messages) must never be used as label values —
// they would unbound the metric cardinality.
func classifyVaultErr(err error) string {
	if err == nil {
		return "ok"
	}
	var respErr *vaultapi.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "denied"
		case http.StatusNotFound:
			return "not_found"
		case http.StatusTooManyRequests:
			return "throttled"
		default:
			if respErr.StatusCode >= 500 {
				return "server_error"
			}
			return "client_error"
		}
	}
	return "unreachable"
}

// IsForbidden returns true if the error is a Vault 403 response, indicating
// the token is invalid, revoked, or lacks permissions.
func IsForbidden(err error) bool {
	var respErr *vaultapi.ResponseError
	if errors.As(err, &respErr) {
		return respErr.StatusCode == http.StatusForbidden
	}
	return false
}

// ReadSecondsField extracts an integer-seconds value from a Vault
// secret data map, handling the json.Number / float64 / int variants
// the underlying decoder may produce. Returns (0, false) when the key
// is missing or the value isn't a parseable number.
//
// Lives in internal/vault because every call site is reading a field
// off a *vaultapi.Secret's data map. Used by the lifecycle manager
// for ttl / creation_ttl and by the CLI login-check for the same
// fields; centralising avoids the duplicated type switch silently
// diverging (e.g. when a future Vault SDK change introduces a
// uint64 wire form).
func ReadSecondsField(data map[string]any, key string) (int64, bool) {
	v, ok := data[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		s, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return s, true
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

// ReadKVv2CustomMetadata returns the custom_metadata of the secret at path:
// the string map KVv2 keeps beside a secret's versions rather than inside any
// one of them. found is false when nothing exists at the path.
//
// It reads <mount>/metadata/<path>, a different policy path from the data
// read ReadKVv2 makes, so a token may hold one capability and not the other.
func (c *Client) ReadKVv2CustomMetadata(ctx context.Context, mount, path string) (meta map[string]string, found bool, err error) {
	md, err := c.raw.KVv2(mount).GetMetadata(ctx, path)
	if err != nil {
		if isNotFound(err) || errors.Is(err, vaultapi.ErrSecretNotFound) {
			observability.RecordVaultCall(ctx, "read_metadata", "not_found")
			return nil, false, nil
		}
		observability.RecordVaultCall(ctx, "read_metadata", classifyVaultErr(err))
		return nil, false, fmt.Errorf("read kv metadata %s/%s: %w", mount, path, err)
	}
	if md == nil {
		observability.RecordVaultCall(ctx, "read_metadata", "not_found")
		return nil, false, nil
	}
	observability.RecordVaultCall(ctx, "read_metadata", "ok")
	meta = make(map[string]string, len(md.CustomMetadata))
	for k, v := range md.CustomMetadata {
		// Vault stores custom_metadata as string to string; anything else
		// would be a response this client does not understand, and dropping
		// it is safer than inventing a rendering for it.
		if s, ok := v.(string); ok {
			meta[k] = s
		}
	}
	return meta, true, nil
}

// PatchKVv2CustomMetadata merges meta into the custom_metadata of the secret
// at path, leaving the keys it does not name — and every other metadata
// setting, such as max_versions — as they were.
func (c *Client) PatchKVv2CustomMetadata(ctx context.Context, mount, path string, meta map[string]string) error {
	custom := make(map[string]interface{}, len(meta))
	for k, v := range meta {
		custom[k] = v
	}
	err := c.raw.KVv2(mount).PatchMetadata(ctx, path, vaultapi.KVMetadataPatchInput{CustomMetadata: custom})
	if err != nil {
		observability.RecordVaultCall(ctx, "write_metadata", classifyVaultErr(err))
		return fmt.Errorf("patch kv metadata %s/%s: %w", mount, path, err)
	}
	observability.RecordVaultCall(ctx, "write_metadata", "ok")
	return nil
}
