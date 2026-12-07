// Package regfile renders a dotvault configuration as a Windows
// Registry (.reg) file targeting HKLM\SOFTWARE\Policies\goodtune\dotvault.
//
// The output is the canonical "Windows Registry Editor Version 5.00"
// format encoded as UTF-16LE with a BOM, matching what regedit.exe
// produces and what Group Policy tooling expects.
package regfile

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/goodtune/dotvault/internal/config"
)

const (
	rootKey    = `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\goodtune\dotvault`
	header     = "Windows Registry Editor Version 5.00\r\n\r\n"
	maxLineLen = 76
)

// Generate produces .reg file content for cfg encoded as UTF-16LE with BOM.
func Generate(cfg *config.Config) ([]byte, error) {
	text, err := GenerateText(cfg)
	if err != nil {
		return nil, err
	}
	return encodeUTF16LE(text), nil
}

// GenerateText produces .reg file content for cfg as plain text using the
// same Windows Registry Editor Version 5.00 format as Generate, but without
// UTF-16LE encoding. Useful for tests and for callers that want to inspect
// or post-process the output.
func GenerateText(cfg *config.Config) (string, error) {
	e := &emitter{}
	e.WriteString(header)

	e.writeTopLevel(cfg)

	e.writeVault(cfg.Vault)
	e.writeMTLS(cfg.Vault.MTLS)
	e.writeSync(cfg.Sync)
	e.writeWeb(cfg.Web)
	e.writeObservability(cfg.Observability)
	e.writeRemoteConfig(cfg.RemoteConfig)
	e.writeAgent(cfg.Agent)
	e.writeAPI(cfg.API)
	e.writeFUSE(cfg.FUSE)
	e.writeDocker(cfg.Docker)
	e.writeClientCert(cfg.ClientCert)
	e.writeBrowser(cfg.Browser)
	e.writeSSH(cfg.SSH)
	e.writeRules(cfg.Rules)
	e.writeEnrolments(cfg.Enrolments)

	if e.err != nil {
		return "", e.err
	}
	return e.b.String(), nil
}

// emitter is a strings.Builder wrapper that captures the first error
// encountered so the rendering walk can carry on without if/return
// noise at every call site.
type emitter struct {
	b   strings.Builder
	err error
}

func (e *emitter) WriteString(s string) { e.b.WriteString(s) }

func (e *emitter) fail(format string, args ...any) {
	if e.err == nil {
		e.err = fmt.Errorf(format, args...)
	}
}

func (e *emitter) writeKey(path string) {
	fmt.Fprintf(&e.b, "[%s]\r\n", path)
}

// writeKeyDeletion emits a `[-PATH]` stanza which instructs registry
// import to delete the given key (and all subkeys/values). Used to make
// the export idempotent for sections where the set of subkeys is
// determined dynamically by the YAML.
func (e *emitter) writeKeyDeletion(path string) {
	fmt.Fprintf(&e.b, "[-%s]\r\n\r\n", path)
}

// writeTopLevel emits the root policy key plus the values that live directly
// under it (not inside a named subsection). Currently just BypassSystemConfig,
// which gates whether a --config command-line override is honoured on a
// machine carrying this policy.
func (e *emitter) writeTopLevel(cfg *config.Config) {
	e.writeKey(rootKey)
	e.writeBool("BypassSystemConfig", cfg.BypassSystemConfig)
	e.WriteString("\r\n")
}

func (e *emitter) writeVault(v config.VaultConfig) {
	e.writeKey(rootKey + `\Vault`)
	e.writeString("Address", v.Address)
	e.writeString("AuthMethod", v.AuthMethod)
	e.writeString("AuthMount", v.AuthMount)
	e.writeString("AuthRole", v.AuthRole)
	e.writeDWORD("OIDCCallbackPort", uint32(v.OIDCCallbackPort))
	e.writeString("CACert", v.CACert)
	e.writeString("KVMount", v.KVMount)
	e.writeString("UserPrefix", v.UserPrefix)
	// Emit TokenSockets whenever non-nil so an explicit empty list round-trips
	// as an empty REG_MULTI_SZ, matching Policies; nil (absent) emits nothing.
	//
	// No `-` deletion stanza is emitted for the legacy Vault\TokenSocket REG_SZ:
	// a `.reg` merge cannot express the absence of a single value, and it does
	// not need to — a present TokenSockets always wins on read, so a stale
	// TokenSocket left behind is inert. It is removed outright with #172.
	if v.TokenSockets != nil {
		e.writeMultiString("TokenSockets", v.TokenSockets)
	}
	e.writeBool("BorrowOnly", v.BorrowOnly)
	// Emit Policies whenever non-nil so an explicit empty list round-trips as an
	// empty REG_MULTI_SZ rather than being silently dropped, matching the OAuth
	// Scopes / agent Principals treatment.
	if v.Policies != nil {
		e.writeMultiString("Policies", v.Policies)
	}
	e.writeBool("NoDefaultPolicy", v.NoDefaultPolicy)
	e.writeBool("DisableTokenRenewal", v.DisableTokenRenewal)
	e.writeBool("TLSSkipVerify", v.TLSSkipVerify)
	e.WriteString("\r\n")
}

// writeMTLS emits the cert-auth (mtls / mtls+tpm) settings under a dedicated
// Vault\MTLS subkey, with the bring-your-own paths nested under Vault\MTLS\BYO.
// Scalars are always emitted (empty as "") so a re-import clears stale values,
// matching the Web/Observability idempotency pattern.
func (e *emitter) writeMTLS(m config.MTLSConfig) {
	mtlsKey := rootKey + `\Vault\MTLS`
	e.writeKey(mtlsKey)
	e.writeString("BootstrapMethod", m.BootstrapMethod)
	e.writeString("BootstrapMount", m.BootstrapMount)
	e.writeString("CertMount", m.CertMount)
	e.writeString("CertRole", m.CertRole)
	e.writeString("PKIMount", m.PKIMount)
	e.writeString("PKIRole", m.PKIRole)
	e.writeString("KeyType", m.KeyType)
	e.writeDWORD("KeyBits", uint32(m.KeyBits))
	e.writeString("CommonName", m.CommonName)
	e.writeString("TTL", m.TTL)
	e.writeString("ReissueBefore", m.ReissueBefore)
	e.writeString("StorageDir", m.StorageDir)
	e.writeBool("SealToPCRs", m.SealToPCRs)
	// Tri-state: emitted only when explicitly set, following the Agent
	// WindowsPutty pattern. Always emitting it would pin an unset field to
	// whatever the export observed, turning "inherit the default" into a
	// hardcoded value on the next import — and for this field that would
	// silently freeze a security default an operator never chose.
	if m.RevokeSuperseded != nil {
		e.writeBool("RevokeSuperseded", *m.RevokeSuperseded)
	}
	e.WriteString("\r\n")

	byoKey := mtlsKey + `\BYO`
	e.writeKey(byoKey)
	e.writeString("Cert", m.BYO.Cert)
	e.writeString("Key", m.BYO.Key)
	e.WriteString("\r\n")
}

func (e *emitter) writeSync(s config.SyncConfig) {
	// Emit RawInterval as the user wrote it (or empty if they relied on
	// the daemon's 15m default). Avoid s.Interval.String() because Go's
	// time.Duration formatter produces verbose forms like "15m0s" for
	// what the YAML expressed as "15m"; that round-trip is technically
	// valid but pollutes diffs of exported .reg files.
	e.writeKey(rootKey + `\Sync`)
	e.writeString("Interval", s.RawInterval)
	e.WriteString("\r\n")
}

func (e *emitter) writeWeb(w config.WebConfig) {
	e.writeKey(rootKey + `\Web`)
	e.writeBool("Enabled", w.Enabled)
	e.writeString("Listen", w.Listen)
	// LoginText / SecretViewText are markdown blobs that may span multiple
	// lines; writeString falls through to hex(1) when it spots a newline or
	// non-ASCII byte, so they round-trip the same way rule templates do.
	e.writeString("LoginText", w.LoginText)
	e.writeString("SecretViewText", w.SecretViewText)
	// Emit whenever non-nil so an explicit empty list round-trips as an empty
	// REG_MULTI_SZ rather than being dropped, matching the Vault Policies /
	// OAuth Scopes / agent Principals treatment. Here that matters twice
	// over: an empty list is how a policy revokes editing a base config
	// granted, and a dropped value would silently restore it.
	if w.EditablePaths != nil {
		e.writeMultiString("EditablePaths", w.EditablePaths)
	}
	e.WriteString("\r\n")
}

// writeObservability emits the Observability section: the scalar fields,
// then the Headers map as a dedicated subkey.
//
// Headers routinely carry OTLP bearer tokens, but dotvault treats config
// conversion as lossless in every direction (mirroring
// ObservabilityConfig, which no longer strips them on YAML export), so they
// are emitted verbatim. Each header is a REG_SZ value under
// Observability\Headers named after the header key; header names are case
// preserved (HTTP folds case, but a faithful round-trip keeps the authored
// form). Like Rules / Enrolments / Agent\Keys the dynamic subtree is
// deleted before re-creation so a header removed from the source clears on
// re-import rather than lingering.
func (e *emitter) writeObservability(o config.ObservabilityConfig) {
	e.writeKey(rootKey + `\Observability`)
	e.writeBool("Enabled", o.Enabled)
	e.writeString("Endpoint", o.Endpoint)
	e.writeString("Protocol", o.Protocol)
	e.writeBool("Insecure", o.Insecure)
	// Emit RawInterval as the user wrote it (matching writeSync); the value
	// name mirrors the YAML key (export_interval) capitalised for the registry.
	e.writeString("ExportInterval", o.RawInterval)
	e.WriteString("\r\n")

	// Always pre-delete the Headers subtree so removals round-trip. No-op on
	// a registry that never had it.
	e.writeKeyDeletion(rootKey + `\Observability\Headers`)
	if len(o.Headers) > 0 {
		e.writeKey(rootKey + `\Observability\Headers`)
		e.writeHeaderValues(o.Headers)
		e.WriteString("\r\n")
	}

	e.writeObservabilitySignal("Metrics", o.Metrics)
	e.writeObservabilitySignal("Logs", o.Logs)
}

// writeObservabilitySignal emits one per-signal override block as an
// Observability subkey. The tri-state Enabled/Insecure DWORDs are emitted
// only when explicitly set, following the Agent WindowsPutty pattern — an
// unset value must round-trip as "inherit", not be pinned to whatever the
// export observed.
//
// The Headers subtree distinguishes nil from explicitly-empty by KEY
// PRESENCE: an empty-but-present key means "this signal sends no headers"
// (suppressing the shared credentials), while an absent key means inherit.
// Collapsing the two — as is harmless for the shared map, where they mean
// the same thing — would silently re-attach the shared bearer token to a
// signal the operator explicitly excluded it from.
func (e *emitter) writeObservabilitySignal(name string, sig config.ObservabilitySignalConfig) {
	sigKey := rootKey + `\Observability\` + name
	// Pre-delete the whole signal subtree (Headers included) before
	// recreation. The tri-state DWORDs are emitted only when set, so
	// without the deletion a value cleared in the source would linger in
	// the registry across a re-import — and a stale Insecure=1 silently
	// keeping plaintext transport is exactly the kind of leftover this
	// idempotency pattern exists to prevent.
	e.writeKeyDeletion(sigKey)
	e.writeKey(sigKey)
	if sig.Enabled != nil {
		e.writeBool("Enabled", *sig.Enabled)
	}
	e.writeString("Endpoint", sig.Endpoint)
	e.writeString("Protocol", sig.Protocol)
	if sig.Insecure != nil {
		e.writeBool("Insecure", *sig.Insecure)
	}
	e.writeString("Temporality", sig.Temporality)
	e.WriteString("\r\n")

	if sig.Headers != nil {
		e.writeKey(sigKey + `\Headers`)
		e.writeHeaderValues(sig.Headers)
		e.WriteString("\r\n")
	}
}

// writeHeaderValues emits a header map's entries sorted by name, case
// preserved (HTTP folds case, but a faithful round-trip keeps the authored
// form).
func (e *emitter) writeHeaderValues(headers map[string]string) {
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		e.writeString(n, headers[n])
	}
}

// writeRemoteConfig emits the RemoteConfig section: the scalar fields, then
// the Headers map as a dedicated subkey, following the Observability\Headers
// pattern exactly — the dynamic subtree is deleted before re-creation so a
// header removed from the source clears on re-import. Unlike observability
// headers these values are not credentials (they are client-asserted
// dimension labels like X-Dotvault-Env), but they share the same
// verbatim-name, lossless round-trip contract.
func (e *emitter) writeRemoteConfig(r config.RemoteConfig) {
	e.writeKey(rootKey + `\RemoteConfig`)
	e.writeString("URL", r.URL)
	// Emit RawRefreshInterval as the user wrote it (matching writeSync); the
	// value name mirrors the YAML key (refresh_interval) capitalised for the
	// registry.
	e.writeString("RefreshInterval", r.RawRefreshInterval)
	e.writeString("CACert", r.CACert)
	e.WriteString("\r\n")

	// Always pre-delete the Headers subtree so removals round-trip. No-op on
	// a registry that never had it.
	e.writeKeyDeletion(rootKey + `\RemoteConfig\Headers`)
	if len(r.Headers) == 0 {
		return
	}
	e.writeKey(rootKey + `\RemoteConfig\Headers`)
	names := make([]string, 0, len(r.Headers))
	for n := range r.Headers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		e.writeString(n, r.Headers[n])
	}
	e.WriteString("\r\n")
}

// writeAgent emits the Agent section: the scalar Enabled / Unix / Windows
// transport settings, the Relay block, and an ordered Keys subtree.
//
// Two subtrees are deleted before re-creation, for the same reason reached by
// different routes. Keys is dynamically sized, so — like Rules and Enrolments
// — a key removed from YAML would otherwise linger in the registry on
// re-import; list order is preserved by naming each key subkey after its
// zero-based index (`Keys\0`, `Keys\1`, …), which the parser sorts
// numerically to rebuild the slice. Relay is fixed-shape but holds a
// tri-state: `Enabled` is written only when the operator expressed a
// preference, so without the pre-deletion, dropping `relay.enabled: false`
// from YAML would re-import a document that leaves the old `Enabled=0` in
// place — the registry keeping the relay off while the config no longer says
// so, which is exactly the divergence a lossless round trip must not produce.
func (e *emitter) writeAgent(a config.AgentConfig) {
	e.writeKey(rootKey + `\Agent`)
	e.writeBool("Enabled", a.Enabled)
	e.writeString("UnixPath", a.Unix.Path)
	e.writeString("WindowsPipe", a.Windows.Pipe)
	// Putty is tri-state (default true): emit the DWORD only when explicitly
	// set so an unset value round-trips as the default rather than being
	// pinned to whatever the export observed.
	if a.Windows.Putty != nil {
		e.writeBool("WindowsPutty", *a.Windows.Putty)
	}
	e.WriteString("\r\n")

	// The relay block gets its own subkey, matching the YAML nesting.
	// Pre-deleted so a dropped `relay.enabled` preference clears rather than
	// surviving as a stale DWORD; see the doc comment above.
	e.writeKeyDeletion(rootKey + `\Agent\Relay`)
	e.writeKey(rootKey + `\Agent\Relay`)
	// Enabled is tri-state (default true) for the same reason as WindowsPutty:
	// emitting it unconditionally would pin an unset field to whatever the
	// export happened to observe, so an operator who never expressed a
	// preference would come back from a round-trip having expressed one.
	if a.Relay.Enabled != nil {
		e.writeBool("Enabled", *a.Relay.Enabled)
	}
	e.writeString("Socket", a.Relay.Socket)
	e.writeString("Pipe", a.Relay.Pipe)
	e.WriteString("\r\n")

	// Always pre-delete the Keys subtree so removals round-trip. This is a
	// no-op on a registry that never had it.
	e.writeKeyDeletion(rootKey + `\Agent\Keys`)
	if len(a.Keys) == 0 {
		return
	}
	e.writeKey(rootKey + `\Agent\Keys`)
	e.WriteString("\r\n")
	for i, k := range a.Keys {
		e.writeAgentKey(i, k)
	}
}

// writeAPI emits the API section (the local API socket). Flat scalars under
// one key: the YAML nests the path under `unix:` so a future `windows:` block
// has somewhere to go, but a lone value is not worth a subkey. The Agent
// section's transports are flat for the same reason, while its Relay block
// does get one — the dividing line is whether the YAML block groups several
// related settings an administrator thinks of as one thing, not whether the
// YAML happens to nest.
func (e *emitter) writeAPI(a config.APIConfig) {
	e.writeKey(rootKey + `\API`)
	e.writeBool("Enabled", a.Enabled)
	e.writeString("UnixPath", a.Unix.Path)
	e.WriteString("\r\n")
}

// writeFUSE emits the filesystem section. Flat scalars under one key, like
// the API section: the YAML has no nesting to mirror here.
//
// Emitted on every platform, including a config exported from Windows where
// nothing can mount a filesystem. The registry is the GPO surface for the
// whole configuration, and an admin managing a mixed fleet sets the section
// for the Linux and macOS machines the same policy covers.
func (e *emitter) writeFUSE(f config.FUSEConfig) {
	e.writeKey(rootKey + `\FUSE`)
	e.writeBool("Enabled", f.Enabled)
	e.writeString("Mountpoint", f.Mountpoint)
	e.writeBool("ReadWrite", f.ReadWrite)
	// The raw string, not the parsed duration: an operator who wrote "1m"
	// must get "1m" back rather than "1m0s", and an unset value must stay
	// unset rather than being frozen at whatever the default happened to be
	// when the config was loaded.
	e.writeString("CacheTTL", f.RawCacheTTL)
	e.WriteString("\r\n")
}

// writeDocker emits the volume plugin section — flat scalars under one key,
// like FUSE, and emitted on every platform for the same mixed-fleet reason.
func (e *emitter) writeDocker(d config.DockerConfig) {
	e.writeKey(rootKey + `\Docker`)
	e.writeBool("Enabled", d.Enabled)
	e.writeString("Socket", d.Socket)
	e.writeString("VolumeDir", d.VolumeDir)
	// The raw string, not the parsed duration — see writeFUSE.
	e.writeString("CacheTTL", d.RawCacheTTL)
	e.WriteString("\r\n")
}

// writeBrowser emits the browser extension section. The key is deleted first
// and recreated so an origin list removed from the YAML is cleared on
// re-import rather than left admitting an extension the policy no longer
// names; the list is emitted whenever it is non-nil, so an explicitly empty
// one — a revocation — survives the round trip.
func (e *emitter) writeBrowser(b config.BrowserConfig) {
	e.writeKeyDeletion(rootKey + `\Browser`)
	e.writeKey(rootKey + `\Browser`)
	e.writeBool("Enabled", b.Enabled)
	e.writeString("Path", b.Path)
	if b.ExtensionOrigins != nil {
		e.writeMultiString("ExtensionOrigins", b.ExtensionOrigins)
	}
	e.WriteString("\r\n")
}

// writeClientCert emits the client certificate section — flat scalars under
// one key, emitted on every platform for the same mixed-fleet reason as FUSE
// and Docker. The key is deleted first and recreated so the one value that is
// omitted when unset, KeyBits, is cleared on re-import rather than left in
// force from an earlier policy; the strings are always emitted, even empty,
// for the same clearing reason.
func (e *emitter) writeClientCert(c config.ClientCertConfig) {
	key := rootKey + `\ClientCert`
	e.writeKeyDeletion(key)
	e.writeKey(key)
	e.writeBool("Enabled", c.Enabled)
	e.writeString("PKIMount", c.PKIMount)
	e.writeString("PKIRole", c.PKIRole)
	e.writeString("CommonName", c.CommonName)
	// The raw string, not the parsed duration — see writeFUSE.
	e.writeString("TTL", c.RawTTL)
	e.writeString("KeyType", c.KeyType)
	if c.KeyBits != 0 {
		e.writeDWORD("KeyBits", uint32(c.KeyBits))
	}
	e.WriteString("\r\n")
}

// writeSSH emits the admin-owned SSH host-CA trust material. The remotes
// list is deliberately absent — it lives in the user-level ssh.yaml, which
// has no registry surface because it must never act as policy.
//
// InsecureIgnoreHostKey is always emitted (even false) so a re-import can
// clear a previously-set downgrade rather than leaving it stuck. The key is
// pre-deleted before recreation, matching the Rules/Enrolments/Agent\Keys
// idempotency pattern, so a CertificateAuthorities list cleared at the
// source round-trips as absent rather than lingering in the registry.
func (e *emitter) writeSSH(s config.SSHConfig) {
	sshKey := rootKey + `\SSH`
	e.writeKeyDeletion(sshKey)
	e.writeKey(sshKey)
	e.writeBool("InsecureIgnoreHostKey", s.InsecureIgnoreHostKey)
	// Emit whenever non-nil so an explicit empty list round-trips as an
	// empty REG_MULTI_SZ rather than being silently dropped, matching the
	// Vault Policies / OAuth Scopes treatment.
	if s.CertificateAuthorities != nil {
		e.writeMultiString("CertificateAuthorities", s.CertificateAuthorities)
	}
	e.WriteString("\r\n")
}

func (e *emitter) writeAgentKey(index int, k config.AgentKeySource) {
	keyPath := fmt.Sprintf(`%s\Agent\Keys\%d`, rootKey, index)
	e.writeKey(keyPath)
	e.writeString("Source", k.Source)
	e.writeString("PathPrefix", k.PathPrefix)
	e.writeString("Mount", k.Mount)
	e.writeString("Role", k.Role)
	e.writeString("TTL", k.TTL)
	e.writeBool("EphemeralKey", k.EphemeralKey)
	// Emit Principals whenever non-nil so an explicit empty list round-trips
	// as an empty REG_MULTI_SZ rather than being silently dropped, matching
	// the OAuth Scopes treatment.
	if k.Principals != nil {
		e.writeMultiString("Principals", k.Principals)
	}
	e.WriteString("\r\n")
}

func (e *emitter) writeRules(rules []config.Rule) {
	// Delete the whole Rules subtree before re-creating it. Because the
	// registry loader enumerates every subkey under Rules, an additive
	// export would let rules removed from YAML keep syncing secrets on
	// machines where they were previously imported. Pre-deleting makes
	// the .reg file an idempotent statement of intent rather than a
	// merge against existing state.
	e.writeKeyDeletion(rootKey + `\Rules`)
	if len(rules) == 0 {
		// No rules to re-create; the deletion stanza alone wipes the subtree.
		return
	}
	e.writeKey(rootKey + `\Rules`)
	e.WriteString("\r\n")

	sorted := append([]config.Rule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, r := range sorted {
		e.writeRule(r)
	}
}

func (e *emitter) writeRule(r config.Rule) {
	if err := validateKeyName(r.Name); err != nil {
		e.fail("rule %q: %w", r.Name, err)
		return
	}
	rulePath := rootKey + `\Rules\` + r.Name
	e.writeKey(rulePath)
	e.writeString("Description", r.Description)
	e.writeBool("TargetDeleteNulls", r.Target.DeleteNulls)
	e.writeString("TargetFormat", r.Target.Format)
	e.writeString("TargetMerge", r.Target.Merge)
	e.writeString("TargetPath", r.Target.Path)
	e.writeString("TargetTemplate", r.Target.Template)
	e.writeString("VaultKey", r.VaultKey)
	e.WriteString("\r\n")

	if r.OAuth == nil {
		return
	}
	e.writeKey(rulePath + `\OAuth`)
	e.writeString("EnginePath", r.OAuth.EnginePath)
	e.writeString("Provider", r.OAuth.Provider)
	// Emit Scopes whenever the slice is non-nil so an explicit empty list
	// (`scopes: []` in YAML) round-trips as an empty REG_MULTI_SZ rather
	// than being silently dropped.
	if r.OAuth.Scopes != nil {
		e.writeMultiString("Scopes", r.OAuth.Scopes)
	}
	e.WriteString("\r\n")
}

func (e *emitter) writeEnrolments(enrolments map[string]config.Enrolment) {
	// Same idempotency story as writeRules: wipe the Enrolments subtree
	// first so enrolments (and their Settings) removed from YAML are also
	// removed from the registry on re-import.
	e.writeKeyDeletion(rootKey + `\Enrolments`)
	if len(enrolments) == 0 {
		return
	}
	e.writeKey(rootKey + `\Enrolments`)
	e.WriteString("\r\n")

	names := make([]string, 0, len(enrolments))
	for n := range enrolments {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		e.writeEnrolment(n, enrolments[n])
	}
}

func (e *emitter) writeEnrolment(name string, en config.Enrolment) {
	if err := validateKeyName(name); err != nil {
		e.fail("enrolment %q: %w", name, err)
		return
	}
	enrolPath := rootKey + `\Enrolments\` + name
	e.writeKey(enrolPath)
	e.writeString("Engine", en.Engine)
	// HelpText is markdown that may span multiple lines; writeString falls
	// through to hex(1) the same way Web's LoginText/SecretViewText do.
	// Always emitted (even empty) so a re-import clears a stale value.
	e.writeString("HelpText", en.HelpText)
	e.WriteString("\r\n")

	if len(en.Settings) == 0 {
		return
	}
	e.writeSettingsBlock(name, enrolPath+`\Settings`, "", en.Settings)
}

// writeSettingsBlock emits a Settings (or nested settings) block as a
// registry key plus its scalar values, then recursively emits any
// nested-map values as further subkeys. settingPath is the dotted-key
// breadcrumb used in error messages so users can locate problematic
// entries in their YAML; the empty string means "top-level".
func (e *emitter) writeSettingsBlock(enrolment, keyPath, settingPath string, m map[string]any) {
	e.writeKey(keyPath)

	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Emit scalar (and string-list) values first so the resulting .reg
	// file has a predictable shape: subkeys live at the bottom of each
	// section, matching how the Windows registry editor displays them.
	var nested []string
	for _, k := range keys {
		full := joinSettingPath(settingPath, k)
		switch v := m[k].(type) {
		case map[string]any:
			nested = append(nested, k)
		default:
			e.writeSetting(enrolment, full, k, v)
		}
	}
	e.WriteString("\r\n")

	for _, k := range nested {
		full := joinSettingPath(settingPath, k)
		sub := m[k].(map[string]any)
		if err := validateKeyName(k); err != nil {
			e.fail("enrolments[%q].settings[%q]: %w", enrolment, full, err)
			return
		}
		e.writeSettingsBlock(enrolment, keyPath+`\`+k, full, sub)
	}
}

func joinSettingPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// writeSetting emits a single scalar (or string-list) enrolment setting.
// Strings become REG_SZ; slices of strings become REG_MULTI_SZ. Nested
// maps are handled by writeSettingsBlock (subkey recursion), so they
// never reach this function.
//
// The registry reader only knows how to deserialise REG_SZ / REG_MULTI_SZ
// at any one level, so any other value type is treated as an error
// rather than silently dropped: a partial export that disagrees with
// the source YAML is worse than a hard failure.
//
// Empty lists are preserved as empty REG_MULTI_SZ rather than dropped:
// in YAML an explicit `[]` differs from an absent key, and engines that
// override defaults from the presence of a list (e.g. GitHub's `scopes`)
// rely on that distinction.
func (e *emitter) writeSetting(enrolment, settingPath, name string, value any) {
	switch v := value.(type) {
	case string:
		e.writeString(name, v)
	case []string:
		if v != nil {
			e.writeMultiString(name, v)
		}
	case []any:
		strs := make([]string, 0, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				e.fail("enrolments[%q].settings[%q][%d]: cannot represent %T in registry; only strings are supported", enrolment, settingPath, i, item)
				return
			}
			strs = append(strs, s)
		}
		e.writeMultiString(name, strs)
	default:
		e.fail("enrolments[%q].settings[%q]: cannot represent %T in registry; only strings, string lists, and nested maps are supported", enrolment, settingPath, value)
	}
}

// writeString emits a REG_SZ value. Plain ASCII without control characters
// is emitted in quoted form; anything else falls through to hex(1) so that
// templates with embedded newlines round-trip correctly.
//
// Empty strings are emitted explicitly as `"<Name>"=""` rather than
// omitted, so that re-importing an exported .reg clears any value
// previously configured for the same name. Without this, removing an
// optional field from YAML would leave stale registry data on machines
// where the policy was previously applied.
func (e *emitter) writeString(name, value string) {
	if err := validateValueName(name); err != nil {
		e.fail("%w", err)
		return
	}
	if err := rejectEmbeddedNUL(name, value); err != nil {
		e.fail("%w", err)
		return
	}
	if needsHex(value) {
		e.writeHexValue(name, 1, utf16StringBytes(value))
		return
	}
	fmt.Fprintf(&e.b, "%s=%s\r\n", quoteREGName(name), quoteREGSZ(value))
}

func (e *emitter) writeBool(name string, value bool) {
	if err := validateValueName(name); err != nil {
		e.fail("%w", err)
		return
	}
	v := uint32(0)
	if value {
		v = 1
	}
	fmt.Fprintf(&e.b, "%s=dword:%08x\r\n", quoteREGName(name), v)
}

// writeDWORD emits an arbitrary REG_DWORD value (unlike writeBool, which is
// always 0 or 1). Always emitted, even zero, so a re-import clears a stale
// non-zero value.
func (e *emitter) writeDWORD(name string, value uint32) {
	if err := validateValueName(name); err != nil {
		e.fail("%w", err)
		return
	}
	fmt.Fprintf(&e.b, "%s=dword:%08x\r\n", quoteREGName(name), value)
}

func (e *emitter) writeMultiString(name string, values []string) {
	if err := validateValueName(name); err != nil {
		e.fail("%w", err)
		return
	}
	// Embedded NUL in a list element would split or truncate the entry on
	// import because REG_MULTI_SZ uses NUL as the element delimiter.
	for i, v := range values {
		if strings.IndexByte(v, 0) >= 0 {
			e.fail("registry value %q list element [%d] contains an embedded NUL byte; REG_MULTI_SZ uses NUL as a delimiter and cannot represent it", name, i)
			return
		}
	}
	e.writeHexValue(name, 7, utf16MultiStringBytes(values))
}

// writeHexValue emits a hex(<kind>):... value, wrapping at maxLineLen
// using the standard backslash continuation that regedit.exe produces.
// Continuation lines are prefixed with two spaces; that indent is included
// in the running length so emitted lines do not exceed maxLineLen.
//
// The first byte is always emitted on the same line as the head so we never
// produce a degenerate first line of just `<head>\` with no payload byte.
// If the head plus first byte cannot fit (excluding any later wrap budget),
// generation fails with an explicit error rather than emitting malformed
// output.
//
// Lengths are measured in runes rather than bytes so Unicode value names
// don't trigger spurious wraps or false "too long" errors. Hex tokens
// (`,XX`) and the indent are pure ASCII, so rune count matches column
// count for everything we append.
func (e *emitter) writeHexValue(name string, kind int, data []byte) {
	head := fmt.Sprintf("%s=hex(%d):", quoteREGName(name), kind)
	headLen := utf8.RuneCountInString(head)
	if len(data) == 0 {
		e.b.WriteString(head + "\r\n")
		return
	}
	firstToken := fmt.Sprintf("%02x", data[0])
	// Reserve two columns for the trailing ",\\" if a continuation is needed.
	if headLen+len(firstToken) > maxLineLen-2 {
		e.fail("registry value name %q is too long to encode as hex(%d) within %d columns", name, kind, maxLineLen)
		return
	}
	cur := head + firstToken
	curLen := headLen + len(firstToken)
	for _, by := range data[1:] {
		token := fmt.Sprintf("%02x", by)
		// Reserve two columns for the trailing ",\\" on a continuation line.
		if curLen+1+len(token) > maxLineLen-2 {
			e.b.WriteString(cur + ",\\\r\n")
			cur = "  " + token
			curLen = 2 + len(token)
			continue
		}
		cur += "," + token
		curLen += 1 + len(token)
	}
	e.b.WriteString(cur + "\r\n")
}

// utf16StringBytes encodes a single string as UTF-16LE bytes terminated
// by a single NUL (0x00 0x00).
func utf16StringBytes(s string) []byte {
	runes := utf16.Encode([]rune(s))
	runes = append(runes, 0)
	return runesToLE(runes)
}

// utf16MultiStringBytes encodes a REG_MULTI_SZ as a contiguous UTF-16LE
// byte sequence: each string NUL-terminated, plus a final NUL terminator
// (the empty trailing string) when the slice is non-empty. An empty slice
// produces a single NUL pair, matching how regedit.exe emits an empty
// REG_MULTI_SZ.
func utf16MultiStringBytes(values []string) []byte {
	var runes []uint16
	for _, s := range values {
		runes = append(runes, utf16.Encode([]rune(s))...)
		runes = append(runes, 0)
	}
	runes = append(runes, 0)
	return runesToLE(runes)
}

func runesToLE(runes []uint16) []byte {
	out := make([]byte, 2*len(runes))
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[2*i:], r)
	}
	return out
}

// quoteREGSZ wraps s in double quotes and escapes the only two characters
// that have special meaning inside a quoted REG_SZ value.
func quoteREGSZ(s string) string {
	return `"` + escapeREGString(s) + `"`
}

// quoteREGName quotes a value name with the same escape rules as REG_SZ
// values. Value names accepted by Windows are very permissive; the rest
// of the renderer guards against unrepresentable cases via
// validateValueName before calling here.
func quoteREGName(name string) string {
	return `"` + escapeREGString(name) + `"`
}

func escapeREGString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// rejectEmbeddedNUL returns an error if value contains a NUL byte (\x00).
// REG_SZ and REG_MULTI_SZ both use NUL as a terminator, so an embedded NUL
// would be truncated or split when the value is read back on import,
// breaking round-trip. We surface this as a clear error rather than
// silently corrupt the export.
func rejectEmbeddedNUL(name, value string) error {
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("registry value %q contains an embedded NUL byte; REG_SZ cannot represent it", name)
	}
	return nil
}

// validateValueName rejects names that cannot be safely represented inside
// a quoted .reg value name. The .reg format has no escape mechanism for
// control characters or NUL inside quoted strings, so we error out rather
// than silently corrupt the output. Unicode characters are allowed: the
// default UTF-16LE output encodes them faithfully, and the --ascii output
// stays valid UTF-8.
func validateValueName(name string) error {
	if name == "" {
		return fmt.Errorf("registry value name must not be empty")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7F {
			return fmt.Errorf("registry value name %q contains control character U+%04X", name, r)
		}
	}
	return nil
}

// validateKeyName rejects names that cannot appear as a single registry
// key path segment. Key segments may contain Unicode because the default
// .reg output is UTF-16LE and can represent it; however they must not
// contain control characters, `\` (segment separator), or `[`/`]`
// (key-line delimiters) so they cannot break out of the path or
// invalidate the surrounding `.reg` syntax.
func validateKeyName(name string) error {
	if name == "" {
		return fmt.Errorf("registry key name must not be empty")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7F {
			return fmt.Errorf("registry key name %q contains control character U+%04X", name, r)
		}
		switch r {
		case '\\', '[', ']':
			return fmt.Errorf("registry key name %q contains reserved character %q", name, r)
		}
	}
	return nil
}

// needsHex reports whether this renderer should emit s as hex(1) instead
// of a quoted REG_SZ value. Although .reg v5 files can represent Unicode
// in quoted strings when encoded as UTF-16LE, this renderer keeps quoted
// output to printable ASCII so text-oriented output stays plain text;
// anything else (newlines, tabs, non-ASCII) is emitted as hex(1).
func needsHex(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7E {
			return true
		}
	}
	return false
}

// encodeUTF16LE prepends a UTF-16LE BOM and encodes s as UTF-16 little-endian.
func encodeUTF16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	out := make([]byte, 2+2*len(runes))
	out[0] = 0xFF
	out[1] = 0xFE
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[2+2*i:], r)
	}
	return out
}
