//go:build windows

package config

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	// registryPolicyPath is the GPO-managed registry path. Policies are read
	// from HKLM\SOFTWARE\Policies\goodtune\dotvault only. HKCU is intentionally
	// not used as a trusted policy source because it is normally user-writable.
	registryPolicyPath = `SOFTWARE\Policies\goodtune\dotvault`
)

// loadFromRegistry attempts to load configuration from Windows Registry
// Group Policy keys. It reads machine-level values from
// HKLM\SOFTWARE\Policies\goodtune\dotvault. HKCU is not consulted because it
// is user-writable and cannot be treated as a trusted policy boundary.
//
// Returns (nil, false, nil) if no GPO registry keys are found.
func loadFromRegistry() (*Config, bool, error) {
	machine, machineFound, err := readRegistryLayer(registry.LOCAL_MACHINE)
	if err != nil {
		return nil, false, fmt.Errorf("read HKLM registry layer: %w", err)
	}

	if !machineFound {
		return nil, false, nil
	}

	cfg := &Config{}

	slog.Debug("loading machine-level registry configuration",
		"key", `HKLM\`+registryPolicyPath)
	applyRegistryLayer(cfg, machine)

	// Read rules from the machine-level policy key.
	rules, err := readRegistryRules(registry.LOCAL_MACHINE)
	if err != nil {
		return nil, true, fmt.Errorf("read registry rules: %w", err)
	}
	cfg.Rules = rules

	// Read enrolments from the machine-level policy key.
	enrolments, err := readRegistryEnrolments(registry.LOCAL_MACHINE, registryPolicyPath)
	if err != nil {
		return nil, true, fmt.Errorf("read registry enrolments: %w", err)
	}
	cfg.Enrolments = enrolments

	// Read the ordered agent key sources from the machine-level policy key.
	agentKeys, err := readRegistryAgentKeys(registry.LOCAL_MACHINE, registryPolicyPath)
	if err != nil {
		return nil, true, fmt.Errorf("read registry agent keys: %w", err)
	}
	cfg.Agent.Keys = agentKeys

	// Read observability headers (a dynamic key/value map) from the
	// machine-level policy key. The scalar observability fields are handled
	// by applyRegistryLayer above; headers live under their own subkey.
	headers, err := readRegistryObservabilityHeaders(registry.LOCAL_MACHINE, registryPolicyPath)
	if err != nil {
		return nil, true, fmt.Errorf("read registry observability headers: %w", err)
	}
	if len(headers) > 0 {
		cfg.Observability.Headers = headers
	}

	// Read remote-config dimension headers (same dynamic key/value map
	// shape as observability headers, under RemoteConfig\Headers).
	remoteHeaders, err := readRegistryRemoteConfigHeaders(registry.LOCAL_MACHINE, registryPolicyPath)
	if err != nil {
		return nil, true, fmt.Errorf("read registry remote-config headers: %w", err)
	}
	if len(remoteHeaders) > 0 {
		cfg.RemoteConfig.Headers = remoteHeaders
	}

	return cfg, true, nil
}

// readRegistryObservabilityHeaders reads the OTLP header map from
// Observability\Headers under the given basePath. Each header is a REG_SZ
// value whose name is the header key. Returns (nil, nil) when the key does
// not exist. Header names are preserved verbatim (not lowercased like
// enrolment Settings): HTTP folds header case, but a faithful round-trip
// keeps whatever the admin authored.
//
// These values are credentials (OTLP bearer tokens). Config conversion is
// lossless in every direction, so the regfile renderer does emit them and
// this loader reads them back; an admin can also author them directly via
// Group Policy.
func readRegistryObservabilityHeaders(root registry.Key, basePath string) (map[string]string, error) {
	return readRegistryHeaderMap(root, basePath+`\Observability\Headers`)
}

// readRegistryRemoteConfigHeaders reads the remote-config dimension header
// map from RemoteConfig\Headers under the given basePath. Unlike
// observability headers these are not credentials — they are client-asserted
// dimension labels (e.g. X-Dotvault-Env) — but they follow the same
// verbatim-name, lossless round-trip contract.
func readRegistryRemoteConfigHeaders(root registry.Key, basePath string) (map[string]string, error) {
	return readRegistryHeaderMap(root, basePath+`\RemoteConfig\Headers`)
}

// readRegistryHeaderMap reads a dynamic header map: every REG_SZ value
// directly under headersPath, keyed by value name. Returns (nil, nil) when
// the key does not exist or holds no values.
func readRegistryHeaderMap(root registry.Key, headersPath string) (map[string]string, error) {
	headers, present, err := readRegistryHeaderMapPresence(root, headersPath)
	if err != nil || !present || len(headers) == 0 {
		return nil, err
	}
	return headers, nil
}

// readRegistryHeaderMapPresence is the presence-aware variant: it reports
// whether the key exists at all, and returns a non-nil (possibly empty) map
// when it does. The distinction carries meaning for the per-signal
// observability headers, where an empty-but-present key means "this signal
// sends no headers" — suppressing the shared credentials — while an absent
// key means inherit them.
func readRegistryHeaderMapPresence(root registry.Key, headersPath string) (map[string]string, bool, error) {
	key, err := registry.OpenKey(root, headersPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open headers key at %s: %w", headersPath, err)
	}
	defer key.Close()

	info, err := key.Stat()
	if err != nil {
		return nil, true, fmt.Errorf("stat headers key %s: %w", headersPath, err)
	}
	if info.ValueCount == 0 {
		return map[string]string{}, true, nil
	}

	names, err := key.ReadValueNames(int(info.ValueCount))
	if err != nil {
		return nil, true, fmt.Errorf("read header value names at %s: %w", headersPath, err)
	}

	headers := make(map[string]string, len(names))
	for _, name := range names {
		if v, ok := readRegString(key, name); ok {
			headers[name] = v
		} else {
			// A header value of the wrong registry type (e.g. a REG_DWORD)
			// cannot be a header string. Warn rather than silently dropping
			// it — a vanished credential header is a confusing 401 at the
			// collector otherwise. Only the name is logged; the value may
			// be a token.
			slog.Warn("ignoring registry header value with non-string type", "key", headersPath, "name", name)
		}
	}
	return headers, true, nil
}

// registrySignalLayer holds one signal's override values from an
// Observability\Metrics or Observability\Logs subkey.
type registrySignalLayer struct {
	Enabled     *uint32
	Endpoint    string
	Protocol    string
	Insecure    *uint32
	Headers     map[string]string
	Temporality string
}

// readRegistrySignal reads one per-signal observability subkey. An absent
// subkey yields the zero layer (inherit everything).
func readRegistrySignal(root registry.Key, basePath, name string) (registrySignalLayer, error) {
	var l registrySignalLayer
	sigPath := basePath + `\Observability\` + name
	key, err := registry.OpenKey(root, sigPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return l, nil
		}
		return l, fmt.Errorf("open %s policy key: %w", sigPath, err)
	}
	l.Enabled = readRegDWORD(key, "Enabled")
	l.Endpoint, _ = readRegString(key, "Endpoint")
	l.Protocol, _ = readRegString(key, "Protocol")
	l.Insecure = readRegDWORD(key, "Insecure")
	l.Temporality, _ = readRegString(key, "Temporality")
	key.Close()

	headers, present, err := readRegistryHeaderMapPresence(root, sigPath+`\Headers`)
	if err != nil {
		return l, err
	}
	if present {
		l.Headers = headers
	}
	return l, nil
}

// applySignalLayer copies a per-signal registry layer onto the config
// struct, preserving the tri-states (absent DWORD = nil = inherit) and the
// headers presence semantics.
func applySignalLayer(dst *ObservabilitySignalConfig, l registrySignalLayer) {
	if l.Enabled != nil {
		b := *l.Enabled != 0
		dst.Enabled = &b
	}
	if l.Endpoint != "" {
		dst.Endpoint = l.Endpoint
	}
	if l.Protocol != "" {
		dst.Protocol = l.Protocol
	}
	if l.Insecure != nil {
		b := *l.Insecure != 0
		dst.Insecure = &b
	}
	if l.Headers != nil {
		dst.Headers = l.Headers
	}
	if l.Temporality != "" {
		dst.Temporality = l.Temporality
	}
}

// registryLayer holds the flat values read from a single registry hive.
type registryLayer struct {
	// Top-level (values directly under the policy root key).
	BypassSystemConfig *uint32

	// Vault
	VaultAddress             string
	VaultCACert              string
	VaultTLSSkipVerify       *uint32
	VaultKVMount             string
	VaultUserPrefix          string
	VaultAuthMethod          string
	VaultAuthRole            string
	VaultAuthMount           string
	VaultOIDCCallbackPort    *uint32
	VaultPolicies            []string
	VaultNoDefaultPolicy     *uint32
	VaultDisableTokenRenewal *uint32
	VaultTokenSockets        []string
	VaultBorrowOnly          *uint32

	// Vault\MTLS (cert auth), with BYO under Vault\MTLS\BYO.
	MTLSBootstrapMethod  string
	MTLSBootstrapMount   string
	MTLSCertMount        string
	MTLSCertRole         string
	MTLSPKIMount         string
	MTLSPKIRole          string
	MTLSKeyType          string
	MTLSKeyBits          *uint32
	MTLSCommonName       string
	MTLSTTL              string
	MTLSReissueBefore    string
	MTLSStorageDir       string
	MTLSSealToPCRs       *uint32
	MTLSRevokeSuperseded *uint32
	MTLSBYOCert          string
	MTLSBYOKey           string

	// Sync
	SyncInterval string

	// Web
	WebEnabled        *uint32
	WebListen         string
	WebLoginText      string
	WebSecretViewText string
	WebEditablePaths  []string

	// Observability (scalar fields; the Headers map is read separately by
	// readRegistryObservabilityHeaders).
	ObservabilityEnabled  *uint32
	ObservabilityEndpoint string
	ObservabilityProtocol string
	ObservabilityInsecure *uint32
	ObservabilityInterval string

	// Per-signal observability overrides (Observability\Metrics and
	// Observability\Logs subkeys), including each signal's Headers map —
	// non-nil iff the Headers subkey exists, since key presence encodes the
	// "explicitly no headers" state (see readRegistryHeaderMapPresence).
	ObsMetrics registrySignalLayer
	ObsLogs    registrySignalLayer

	// Agent (scalar transport settings; the ordered Keys list is read
	// separately by readRegistryAgentKeys).
	AgentEnabled      *uint32
	AgentUnixPath     string
	AgentWindowsPipe  string
	AgentWindowsPutty *uint32

	// Agent\Relay (the relay block's own subkey, mirroring the YAML nesting).
	AgentRelayEnabled *uint32
	AgentRelaySocket  string
	AgentRelayPipe    string

	// API (local API socket).
	APIEnabled  *uint32
	APIUnixPath string

	// FUSE (the filesystem view of the user's secrets). Present here even
	// though nothing mounts a FUSE filesystem on Windows: the registry is
	// the GPO deployment surface for the whole config, and an admin managing
	// a mixed fleet from one policy must be able to set the section for the
	// Linux and macOS machines in it.
	FUSEEnabled    *uint32
	FUSEMountpoint string
	FUSEReadWrite  *uint32
	FUSECacheTTL   string

	// Docker (the volume plugin). Present for the same mixed-fleet reason as
	// FUSE: nothing serves the plugin on Windows, but the policy an admin
	// authors here is the one the Linux machines beside it load.
	DockerEnabled   *uint32
	DockerSocket    string
	DockerVolumeDir string
	DockerCacheTTL  string

	// ClientCert (client certificates served to other tools). Present for
	// the same mixed-fleet reason as FUSE and Docker.
	ClientCertEnabled    *uint32
	ClientCertPKIMount   string
	ClientCertPKIRole    string
	ClientCertCommonName string
	ClientCertTTL        string
	ClientCertKeyType    string
	ClientCertKeyBits    *uint32

	// Browser (extension admission to the login endpoints).
	// BrowserExtensionOrigins is nil when the value is absent and non-nil,
	// possibly empty, when it is present: an empty list is a revocation and
	// must override a base config's entries, as Web EditablePaths does.
	BrowserEnabled          *uint32
	BrowserPath             string
	BrowserExtensionOrigins []string

	// SSH: the certificate_authorities list and insecure_ignore_host_key flag
	// are admin-owned policy, so — like every other config section — they
	// round-trip through this registry loader, .reg, and YAML alike. The
	// remotes themselves are deliberately excluded: they live only in the
	// user-level ssh.yaml (see config.SSHConfig), because that file is
	// user-writable and must never be treated as policy.
	SSHCertificateAuthorities []string
	SSHInsecureIgnoreHostKey  *uint32

	// RemoteConfig (scalar fields; the Headers map is read separately by
	// readRegistryRemoteConfigHeaders).
	RemoteConfigURL             string
	RemoteConfigRefreshInterval string
	RemoteConfigCACert          string
}

// readRegistryLayer reads dotvault policy values from the given root key.
// Returns the layer, whether the key exists, and any unexpected error.
// A missing key (ErrNotExist) is not an error — it means no policy is set.
func readRegistryLayer(root registry.Key) (registryLayer, bool, error) {
	return readRegistryLayerAt(root, registryPolicyPath)
}

// readRegistryLayerAt is readRegistryLayer with the policy base path supplied
// rather than hardcoded. The seam exists so tests can point the whole loader
// at a scratch key instead of the machine's real policy path — without it the
// only reachable surface is applyRegistryLayer, which takes an already-built
// layer and so cannot catch the failure that matters most here: a subkey path
// or value name that does not match what the emitter writes. That is precisely
// how a bulk rename goes wrong, and it is invisible to a Linux-only CI.
func readRegistryLayerAt(root registry.Key, policyPath string) (registryLayer, bool, error) {
	var layer registryLayer

	key, err := registry.OpenKey(root, policyPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return layer, false, nil
		}
		return layer, false, err
	}
	defer key.Close()

	// Top-level values live directly under the policy root key (no subkey).
	layer.BypassSystemConfig = readRegDWORD(key, "BypassSystemConfig")

	// Read Vault subkey.
	vk, err := registry.OpenKey(root, policyPath+`\Vault`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Vault policy key: %w", err)
	}
	if err == nil {
		defer vk.Close()
		layer.VaultAddress, _ = readRegString(vk, "Address")
		layer.VaultCACert, _ = readRegString(vk, "CACert")
		layer.VaultTLSSkipVerify = readRegDWORD(vk, "TLSSkipVerify")
		layer.VaultKVMount, _ = readRegString(vk, "KVMount")
		layer.VaultUserPrefix, _ = readRegString(vk, "UserPrefix")
		layer.VaultAuthMethod, _ = readRegString(vk, "AuthMethod")
		layer.VaultAuthRole, _ = readRegString(vk, "AuthRole")
		layer.VaultAuthMount, _ = readRegString(vk, "AuthMount")
		layer.VaultOIDCCallbackPort = readRegDWORD(vk, "OIDCCallbackPort")
		layer.VaultPolicies = readRegMultiString(vk, "Policies")
		layer.VaultNoDefaultPolicy = readRegDWORD(vk, "NoDefaultPolicy")
		layer.VaultDisableTokenRenewal = readRegDWORD(vk, "DisableTokenRenewal")
		layer.VaultTokenSockets = readRegistryVaultTokenSockets(vk)
		layer.VaultBorrowOnly = readRegDWORD(vk, "BorrowOnly")
	}

	// Read Vault\MTLS subkey (cert auth) and its nested BYO subkey.
	mk, err := registry.OpenKey(root, policyPath+`\Vault\MTLS`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Vault\\MTLS policy key: %w", err)
	}
	if err == nil {
		defer mk.Close()
		layer.MTLSBootstrapMethod, _ = readRegString(mk, "BootstrapMethod")
		layer.MTLSBootstrapMount, _ = readRegString(mk, "BootstrapMount")
		layer.MTLSCertMount, _ = readRegString(mk, "CertMount")
		layer.MTLSCertRole, _ = readRegString(mk, "CertRole")
		layer.MTLSPKIMount, _ = readRegString(mk, "PKIMount")
		layer.MTLSPKIRole, _ = readRegString(mk, "PKIRole")
		layer.MTLSKeyType, _ = readRegString(mk, "KeyType")
		layer.MTLSKeyBits = readRegDWORD(mk, "KeyBits")
		layer.MTLSCommonName, _ = readRegString(mk, "CommonName")
		layer.MTLSTTL, _ = readRegString(mk, "TTL")
		layer.MTLSReissueBefore, _ = readRegString(mk, "ReissueBefore")
		layer.MTLSStorageDir, _ = readRegString(mk, "StorageDir")
		layer.MTLSSealToPCRs = readRegDWORD(mk, "SealToPCRs")
		layer.MTLSRevokeSuperseded = readRegDWORD(mk, "RevokeSuperseded")
	}
	bk, err := registry.OpenKey(root, policyPath+`\Vault\MTLS\BYO`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Vault\\MTLS\\BYO policy key: %w", err)
	}
	if err == nil {
		defer bk.Close()
		layer.MTLSBYOCert, _ = readRegString(bk, "Cert")
		layer.MTLSBYOKey, _ = readRegString(bk, "Key")
	}

	// Read Sync subkey.
	sk, err := registry.OpenKey(root, policyPath+`\Sync`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Sync policy key: %w", err)
	}
	if err == nil {
		defer sk.Close()
		layer.SyncInterval, _ = readRegString(sk, "Interval")
	}

	// Read Web subkey.
	wk, err := registry.OpenKey(root, policyPath+`\Web`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Web policy key: %w", err)
	}
	if err == nil {
		defer wk.Close()
		layer.WebEnabled = readRegDWORD(wk, "Enabled")
		layer.WebListen, _ = readRegString(wk, "Listen")
		layer.WebLoginText, _ = readRegString(wk, "LoginText")
		layer.WebSecretViewText, _ = readRegString(wk, "SecretViewText")
		layer.WebEditablePaths = readRegMultiString(wk, "EditablePaths")
	}

	// Read Observability subkey (scalar fields only; Headers is a nested
	// key/value map read separately by readRegistryObservabilityHeaders).
	// Without this a GPO-managed daemon would have Observability.Enabled
	// false, Init would short-circuit to an inactive Provider, and the WARN
	// record from LogRegistryConfigManaged would vanish into the no-op
	// global logger — silently dropping the registry-config notification.
	obk, err := registry.OpenKey(root, policyPath+`\Observability`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Observability policy key: %w", err)
	}
	if err == nil {
		defer obk.Close()
		layer.ObservabilityEnabled = readRegDWORD(obk, "Enabled")
		layer.ObservabilityEndpoint, _ = readRegString(obk, "Endpoint")
		layer.ObservabilityProtocol, _ = readRegString(obk, "Protocol")
		layer.ObservabilityInsecure = readRegDWORD(obk, "Insecure")
		layer.ObservabilityInterval, _ = readRegString(obk, "ExportInterval")
	}

	// Per-signal observability overrides.
	if layer.ObsMetrics, err = readRegistrySignal(root, policyPath, "Metrics"); err != nil {
		return layer, false, err
	}
	if layer.ObsLogs, err = readRegistrySignal(root, policyPath, "Logs"); err != nil {
		return layer, false, err
	}

	// Read Agent subkey (scalar transport settings only).
	ak, err := registry.OpenKey(root, policyPath+`\Agent`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Agent policy key: %w", err)
	}
	if err == nil {
		defer ak.Close()
		layer.AgentEnabled = readRegDWORD(ak, "Enabled")
		layer.AgentUnixPath, _ = readRegString(ak, "UnixPath")
		layer.AgentWindowsPipe, _ = readRegString(ak, "WindowsPipe")
		layer.AgentWindowsPutty = readRegDWORD(ak, "WindowsPutty")
		// The relay's settings moved into the Agent\Relay subkey below. A
		// policy still carrying the old flat spelling would otherwise be
		// read as "the relay is unmentioned", i.e. ON — an administrator who
		// wrote Relay=0 to turn it off would silently get it anyway. That
		// direction of failure is unacceptable for an off-switch, so a
		// leftover value is named and refused rather than ignored. Only the
		// switch is worth this: a stale RelaySocket/RelayPipe would drop a
		// pin back to auto-detection, which is a change of endpoint, not a
		// loss of a control.
		if legacy, err := readRegDWORDStrict(ak, "Relay"); err != nil || legacy != nil {
			return layer, false, fmt.Errorf("agent policy: the Relay value under the Agent key was replaced by the Agent\\Relay subkey; move it to Agent\\Relay\\Enabled (leaving it here would read as the relay being unmentioned, which means on)")
		}
	}

	// Read Agent\Relay subkey. Its own key rather than three Relay* values on
	// Agent, so the registry surface has the same shape as the YAML block and
	// an administrator writing policy is not translating between two layouts.
	relayk, err := registry.OpenKey(root, policyPath+`\Agent\Relay`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Agent\\Relay policy key: %w", err)
	}
	if err == nil {
		defer relayk.Close()
		// Strict, unlike the WindowsPutty tri-state: this is an off-switch,
		// and readRegDWORD reports a wrong-typed value as absent, which for
		// this field means "on". An administrator who wrote REG_SZ "0" would
		// get the relay they were trying to turn off, silently. Fail the load
		// and name the value instead — the same reasoning TargetDeleteNulls
		// already applies.
		if layer.AgentRelayEnabled, err = readRegDWORDStrict(relayk, "Enabled"); err != nil {
			return layer, false, fmt.Errorf("agent relay policy: %w", err)
		}
		layer.AgentRelaySocket, _ = readRegString(relayk, "Socket")
		layer.AgentRelayPipe, _ = readRegString(relayk, "Pipe")
	}

	// Read API subkey (local API socket).
	apik, err := registry.OpenKey(root, policyPath+`\API`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open API policy key: %w", err)
	}
	if err == nil {
		defer apik.Close()
		layer.APIEnabled = readRegDWORD(apik, "Enabled")
		layer.APIUnixPath, _ = readRegString(apik, "UnixPath")
	}

	// Read FUSE subkey (the filesystem view).
	fusek, err := registry.OpenKey(root, policyPath+`\FUSE`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open FUSE policy key: %w", err)
	}
	if err == nil {
		defer fusek.Close()
		layer.FUSEEnabled = readRegDWORD(fusek, "Enabled")
		layer.FUSEMountpoint, _ = readRegString(fusek, "Mountpoint")
		layer.FUSEReadWrite = readRegDWORD(fusek, "ReadWrite")
		layer.FUSECacheTTL, _ = readRegString(fusek, "CacheTTL")
	}

	// Read Docker subkey (the volume plugin).
	dockerk, err := registry.OpenKey(root, policyPath+`\Docker`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Docker policy key: %w", err)
	}
	if err == nil {
		defer dockerk.Close()
		layer.DockerEnabled = readRegDWORD(dockerk, "Enabled")
		layer.DockerSocket, _ = readRegString(dockerk, "Socket")
		layer.DockerVolumeDir, _ = readRegString(dockerk, "VolumeDir")
		layer.DockerCacheTTL, _ = readRegString(dockerk, "CacheTTL")
	}

	// Read Browser subkey (extension admission to the login endpoints).
	browserk, err := registry.OpenKey(root, policyPath+`\Browser`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open Browser policy key: %w", err)
	}
	if err == nil {
		defer browserk.Close()
		// Strict: Enabled admits a foreign origin to the secrets it serves,
		// so a mistyped value must fail startup rather than read as either
		// answer.
		layer.BrowserEnabled, err = readRegDWORDStrict(browserk, "Enabled")
		if err != nil {
			return layer, false, fmt.Errorf("read Browser\\Enabled: %w", err)
		}
		layer.BrowserPath, _ = readRegString(browserk, "Path")
		layer.BrowserExtensionOrigins = readRegMultiString(browserk, "ExtensionOrigins")
	}

	// Read ClientCert subkey (client certificates served to other tools).
	clientCertk, err := registry.OpenKey(root, policyPath+`\ClientCert`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open ClientCert policy key: %w", err)
	}
	if err == nil {
		defer clientCertk.Close()
		layer.ClientCertEnabled = readRegDWORD(clientCertk, "Enabled")
		layer.ClientCertPKIMount, _ = readRegString(clientCertk, "PKIMount")
		layer.ClientCertPKIRole, _ = readRegString(clientCertk, "PKIRole")
		layer.ClientCertCommonName, _ = readRegString(clientCertk, "CommonName")
		layer.ClientCertTTL, _ = readRegString(clientCertk, "TTL")
		layer.ClientCertKeyType, _ = readRegString(clientCertk, "KeyType")
		layer.ClientCertKeyBits = readRegDWORD(clientCertk, "KeyBits")
	}

	// Read SSH subkey (host-CA trust material).
	sshk, err := registry.OpenKey(root, policyPath+`\SSH`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open SSH policy key: %w", err)
	}
	if err == nil {
		defer sshk.Close()
		layer.SSHCertificateAuthorities = readRegMultiString(sshk, "CertificateAuthorities")
		layer.SSHInsecureIgnoreHostKey = readRegDWORD(sshk, "InsecureIgnoreHostKey")
	}

	// Read RemoteConfig subkey (scalar fields only; Headers is a nested
	// key/value map read separately by readRegistryRemoteConfigHeaders).
	rk, err := registry.OpenKey(root, policyPath+`\RemoteConfig`, registry.READ)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return layer, false, fmt.Errorf("open RemoteConfig policy key: %w", err)
	}
	if err == nil {
		defer rk.Close()
		layer.RemoteConfigURL, _ = readRegString(rk, "URL")
		layer.RemoteConfigRefreshInterval, _ = readRegString(rk, "RefreshInterval")
		layer.RemoteConfigCACert, _ = readRegString(rk, "CACert")
	}

	return layer, true, nil
}

// applyRegistryLayer merges a registry layer into the config. Only values that
// are *present* in the layer are applied — non-empty strings and non-nil DWORD
// pointers — so a higher-priority layer overrides selectively. Presence, not
// non-zero-ness, gates the merge: a present boolean DWORD of 0 is applied and
// forces the field false (e.g. an explicit BypassSystemConfig=0 clears it).
func applyRegistryLayer(cfg *Config, layer registryLayer) {
	if layer.BypassSystemConfig != nil {
		cfg.BypassSystemConfig = *layer.BypassSystemConfig != 0
	}
	if layer.VaultAddress != "" {
		cfg.Vault.Address = layer.VaultAddress
	}
	if layer.VaultCACert != "" {
		cfg.Vault.CACert = layer.VaultCACert
	}
	if layer.VaultTLSSkipVerify != nil {
		cfg.Vault.TLSSkipVerify = *layer.VaultTLSSkipVerify != 0
	}
	if layer.VaultKVMount != "" {
		cfg.Vault.KVMount = layer.VaultKVMount
	}
	if layer.VaultUserPrefix != "" {
		cfg.Vault.UserPrefix = layer.VaultUserPrefix
	}
	if layer.VaultAuthMethod != "" {
		cfg.Vault.AuthMethod = layer.VaultAuthMethod
	}
	if layer.VaultAuthRole != "" {
		cfg.Vault.AuthRole = layer.VaultAuthRole
	}
	if layer.VaultAuthMount != "" {
		cfg.Vault.AuthMount = layer.VaultAuthMount
	}
	if layer.VaultOIDCCallbackPort != nil {
		cfg.Vault.OIDCCallbackPort = int(*layer.VaultOIDCCallbackPort)
	}
	// Present (non-nil), not non-empty, gates the merge: readRegMultiString
	// returns nil only when the value is absent, so an explicitly-set empty
	// REG_MULTI_SZ still overrides the base — matching the regfile parser's
	// ok-check and keeping the .reg/registry round-trip lossless.
	if layer.VaultPolicies != nil {
		cfg.Vault.Policies = layer.VaultPolicies
	}
	if layer.VaultNoDefaultPolicy != nil {
		cfg.Vault.NoDefaultPolicy = *layer.VaultNoDefaultPolicy != 0
	}
	if layer.VaultDisableTokenRenewal != nil {
		cfg.Vault.DisableTokenRenewal = *layer.VaultDisableTokenRenewal != 0
	}
	if layer.VaultTokenSockets != nil {
		cfg.Vault.TokenSockets = SocketList(layer.VaultTokenSockets)
	}
	if layer.VaultBorrowOnly != nil {
		cfg.Vault.BorrowOnly = *layer.VaultBorrowOnly != 0
	}
	if layer.MTLSBootstrapMethod != "" {
		cfg.Vault.MTLS.BootstrapMethod = layer.MTLSBootstrapMethod
	}
	if layer.MTLSBootstrapMount != "" {
		cfg.Vault.MTLS.BootstrapMount = layer.MTLSBootstrapMount
	}
	if layer.MTLSCertMount != "" {
		cfg.Vault.MTLS.CertMount = layer.MTLSCertMount
	}
	if layer.MTLSCertRole != "" {
		cfg.Vault.MTLS.CertRole = layer.MTLSCertRole
	}
	if layer.MTLSPKIMount != "" {
		cfg.Vault.MTLS.PKIMount = layer.MTLSPKIMount
	}
	if layer.MTLSPKIRole != "" {
		cfg.Vault.MTLS.PKIRole = layer.MTLSPKIRole
	}
	if layer.MTLSKeyType != "" {
		cfg.Vault.MTLS.KeyType = layer.MTLSKeyType
	}
	if layer.MTLSKeyBits != nil {
		cfg.Vault.MTLS.KeyBits = int(*layer.MTLSKeyBits)
	}
	if layer.MTLSCommonName != "" {
		cfg.Vault.MTLS.CommonName = layer.MTLSCommonName
	}
	if layer.MTLSTTL != "" {
		cfg.Vault.MTLS.TTL = layer.MTLSTTL
	}
	if layer.MTLSReissueBefore != "" {
		cfg.Vault.MTLS.ReissueBefore = layer.MTLSReissueBefore
	}
	if layer.MTLSStorageDir != "" {
		cfg.Vault.MTLS.StorageDir = layer.MTLSStorageDir
	}
	if layer.MTLSSealToPCRs != nil {
		cfg.Vault.MTLS.SealToPCRs = *layer.MTLSSealToPCRs != 0
	}
	if layer.MTLSRevokeSuperseded != nil {
		// Tri-state, like Agent\WindowsPutty: an absent value leaves the *bool
		// nil so the default-true applies, rather than pinning it to false.
		b := *layer.MTLSRevokeSuperseded != 0
		cfg.Vault.MTLS.RevokeSuperseded = &b
	}
	if layer.MTLSBYOCert != "" {
		cfg.Vault.MTLS.BYO.Cert = layer.MTLSBYOCert
	}
	if layer.MTLSBYOKey != "" {
		cfg.Vault.MTLS.BYO.Key = layer.MTLSBYOKey
	}
	if layer.SyncInterval != "" {
		cfg.Sync.RawInterval = layer.SyncInterval
	}
	if layer.WebEnabled != nil {
		cfg.Web.Enabled = *layer.WebEnabled != 0
	}
	if layer.WebListen != "" {
		cfg.Web.Listen = layer.WebListen
	}
	if layer.WebLoginText != "" {
		cfg.Web.LoginText = layer.WebLoginText
	}
	if layer.WebSecretViewText != "" {
		cfg.Web.SecretViewText = layer.WebSecretViewText
	}
	// Present (non-nil), not non-empty — see the VaultPolicies merge above
	// for why: an explicitly-set empty REG_MULTI_SZ must be able to revoke a
	// list the base config granted, and for this list in particular the
	// override direction that matters is *removing* editable subtrees.
	if layer.WebEditablePaths != nil {
		cfg.Web.EditablePaths = layer.WebEditablePaths
	}
	if layer.ObservabilityEnabled != nil {
		cfg.Observability.Enabled = *layer.ObservabilityEnabled != 0
	}
	if layer.ObservabilityEndpoint != "" {
		cfg.Observability.Endpoint = layer.ObservabilityEndpoint
	}
	if layer.ObservabilityProtocol != "" {
		cfg.Observability.Protocol = layer.ObservabilityProtocol
	}
	if layer.ObservabilityInsecure != nil {
		cfg.Observability.Insecure = *layer.ObservabilityInsecure != 0
	}
	if layer.ObservabilityInterval != "" {
		cfg.Observability.RawInterval = layer.ObservabilityInterval
	}
	applySignalLayer(&cfg.Observability.Metrics, layer.ObsMetrics)
	applySignalLayer(&cfg.Observability.Logs, layer.ObsLogs)
	if layer.AgentEnabled != nil {
		cfg.Agent.Enabled = *layer.AgentEnabled != 0
	}
	if layer.AgentUnixPath != "" {
		cfg.Agent.Unix.Path = layer.AgentUnixPath
	}
	if layer.AgentWindowsPipe != "" {
		cfg.Agent.Windows.Pipe = layer.AgentWindowsPipe
	}
	if layer.AgentWindowsPutty != nil {
		b := *layer.AgentWindowsPutty != 0
		cfg.Agent.Windows.Putty = &b
	}
	// Tri-state, like Agent\WindowsPutty: an absent value leaves the *bool nil
	// so RelayEnabled's default-true applies, rather than a missing policy
	// value reading as an explicit "off".
	if layer.AgentRelayEnabled != nil {
		b := *layer.AgentRelayEnabled != 0
		cfg.Agent.Relay.Enabled = &b
	}
	if layer.AgentRelaySocket != "" {
		cfg.Agent.Relay.Socket = layer.AgentRelaySocket
	}
	if layer.AgentRelayPipe != "" {
		cfg.Agent.Relay.Pipe = layer.AgentRelayPipe
	}
	if layer.APIEnabled != nil {
		cfg.API.Enabled = *layer.APIEnabled != 0
	}
	if layer.APIUnixPath != "" {
		cfg.API.Unix.Path = layer.APIUnixPath
	}
	if layer.FUSEEnabled != nil {
		cfg.FUSE.Enabled = *layer.FUSEEnabled != 0
	}
	if layer.FUSEMountpoint != "" {
		cfg.FUSE.Mountpoint = layer.FUSEMountpoint
	}
	if layer.FUSEReadWrite != nil {
		cfg.FUSE.ReadWrite = *layer.FUSEReadWrite != 0
	}
	if layer.FUSECacheTTL != "" {
		cfg.FUSE.RawCacheTTL = layer.FUSECacheTTL
	}
	if layer.DockerEnabled != nil {
		cfg.Docker.Enabled = *layer.DockerEnabled != 0
	}
	if layer.DockerSocket != "" {
		cfg.Docker.Socket = layer.DockerSocket
	}
	if layer.DockerVolumeDir != "" {
		cfg.Docker.VolumeDir = layer.DockerVolumeDir
	}
	if layer.DockerCacheTTL != "" {
		cfg.Docker.RawCacheTTL = layer.DockerCacheTTL
	}
	if layer.BrowserEnabled != nil {
		cfg.Browser.Enabled = *layer.BrowserEnabled != 0
	}
	if layer.BrowserPath != "" {
		cfg.Browser.Path = layer.BrowserPath
	}
	if layer.BrowserExtensionOrigins != nil {
		cfg.Browser.ExtensionOrigins = layer.BrowserExtensionOrigins
	}
	if layer.ClientCertEnabled != nil {
		cfg.ClientCert.Enabled = *layer.ClientCertEnabled != 0
	}
	if layer.ClientCertPKIMount != "" {
		cfg.ClientCert.PKIMount = layer.ClientCertPKIMount
	}
	if layer.ClientCertPKIRole != "" {
		cfg.ClientCert.PKIRole = layer.ClientCertPKIRole
	}
	if layer.ClientCertCommonName != "" {
		cfg.ClientCert.CommonName = layer.ClientCertCommonName
	}
	if layer.ClientCertTTL != "" {
		cfg.ClientCert.RawTTL = layer.ClientCertTTL
	}
	if layer.ClientCertKeyType != "" {
		cfg.ClientCert.KeyType = layer.ClientCertKeyType
	}
	if layer.ClientCertKeyBits != nil {
		cfg.ClientCert.KeyBits = int(*layer.ClientCertKeyBits)
	}
	// Present (non-nil), not non-empty, gates the merge — same rationale as
	// VaultPolicies above.
	if layer.SSHCertificateAuthorities != nil {
		cfg.SSH.CertificateAuthorities = layer.SSHCertificateAuthorities
	}
	if layer.SSHInsecureIgnoreHostKey != nil {
		cfg.SSH.InsecureIgnoreHostKey = *layer.SSHInsecureIgnoreHostKey != 0
	}
	if layer.RemoteConfigURL != "" {
		cfg.RemoteConfig.URL = layer.RemoteConfigURL
	}
	if layer.RemoteConfigRefreshInterval != "" {
		cfg.RemoteConfig.RawRefreshInterval = layer.RemoteConfigRefreshInterval
	}
	if layer.RemoteConfigCACert != "" {
		cfg.RemoteConfig.CACert = layer.RemoteConfigCACert
	}
}

// readRegistryRules reads rules from the Rules subkey under the given root
// (HKLM). Each rule is a subkey named after the rule, containing values for
// VaultKey, TargetPath, TargetFormat, etc.
func readRegistryRules(root registry.Key) ([]Rule, error) {
	names, err := readRuleNames(root)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			// Rules subkey absent means no rules are configured via registry.
			return nil, nil
		}
		return nil, fmt.Errorf("enumerate rules at HKLM\\%s\\Rules: %w", registryPolicyPath, err)
	}

	rules := make([]Rule, 0, len(names))
	for _, name := range names {
		rule, err := readSingleRule(root, name)
		if err != nil {
			return nil, fmt.Errorf("read rule %q from HKLM\\%s\\Rules: %w", name, registryPolicyPath, err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// readRuleNames returns the names of rule subkeys under the Rules key.
func readRuleNames(root registry.Key) ([]string, error) {
	key, err := registry.OpenKey(root, registryPolicyPath+`\Rules`, registry.READ)
	if err != nil {
		return nil, err
	}
	defer key.Close()

	info, err := key.Stat()
	if err != nil {
		return nil, err
	}

	names, err := key.ReadSubKeyNames(int(info.SubKeyCount))
	if err != nil {
		return nil, err
	}
	return names, nil
}

// readSingleRule reads a single rule from the registry.
func readSingleRule(root registry.Key, name string) (Rule, error) {
	path := registryPolicyPath + `\Rules\` + name
	key, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		return Rule{}, err
	}
	defer key.Close()

	rule := Rule{Name: name}
	rule.Description, _ = readRegString(key, "Description")
	rule.VaultKey, _ = readRegString(key, "VaultKey")
	rule.Target.Path, _ = readRegString(key, "TargetPath")
	rule.Target.Format, _ = readRegString(key, "TargetFormat")
	rule.Target.Template, _ = readRegString(key, "TargetTemplate")
	rule.Target.Merge, _ = readRegString(key, "TargetMerge")

	// Read strictly, unlike the surrounding fields. readRegDWORD collapses
	// "absent" and "wrong type" into nil, which for this flag would mean an
	// admin who wrote TargetDeleteNulls as a REG_SZ "1" gets DeleteNulls
	// false and believes retired credentials are being removed while they
	// sit on disk. The .reg parser hard-errors on the same mistake; a GPO
	// machine must not be the lenient one.
	deleteNulls, err := readRegDWORDStrict(key, "TargetDeleteNulls")
	if err != nil {
		return Rule{}, fmt.Errorf("rule %q: %w", name, err)
	}
	if deleteNulls != nil {
		rule.Target.DeleteNulls = *deleteNulls != 0
	}

	// Read optional OAuth settings.
	oauthPath := path + `\OAuth`
	ok, oerr := registry.OpenKey(root, oauthPath, registry.READ)
	if oerr != nil && !errors.Is(oerr, registry.ErrNotExist) {
		return Rule{}, fmt.Errorf("open OAuth key at %s: %w", oauthPath, oerr)
	}
	if oerr == nil {
		defer ok.Close()
		oauth := &OAuthConfig{}
		oauth.EnginePath, _ = readRegString(ok, "EnginePath")
		oauth.Provider, _ = readRegString(ok, "Provider")
		oauth.Scopes = readRegMultiString(ok, "Scopes")
		if oauth.EnginePath != "" || oauth.Provider != "" || len(oauth.Scopes) > 0 {
			rule.OAuth = oauth
		}
	}

	return rule, nil
}

// readRegString reads a REG_SZ value, returning ("", false) if not found.
// Unexpected errors (e.g. type mismatch) are logged to aid GPO debugging.
func readRegString(key registry.Key, name string) (string, bool) {
	val, _, err := key.GetStringValue(name)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			slog.Warn("unexpected error reading REG_SZ", "name", name, "error", err)
		}
		return "", false
	}
	return val, true
}

// readRegDWORD reads a REG_DWORD value, returning nil if not found.
// Unexpected errors (e.g. type mismatch) are logged to aid GPO debugging.
func readRegDWORD(key registry.Key, name string) *uint32 {
	val, _, err := key.GetIntegerValue(name)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			slog.Warn("unexpected error reading REG_DWORD", "name", name, "error", err)
		}
		return nil
	}
	v := uint32(val)
	return &v
}

// readRegDWORDStrict reads a REG_DWORD value, returning nil when the value is
// absent and an error when it exists with the wrong type. Use it for values
// where silently reading a mistyped policy as its zero value would be worse
// than refusing to start.
func readRegDWORDStrict(key registry.Key, name string) (*uint32, error) {
	val, _, err := key.GetIntegerValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read REG_DWORD %q: %w (expected a DWORD; a string value here would be read as disabled)", name, err)
	}
	v := uint32(val)
	return &v, nil
}

// readRegMultiString reads a REG_MULTI_SZ value, returning nil if not found.
// Unexpected errors (e.g. type mismatch) are logged to aid GPO debugging.
func readRegMultiString(key registry.Key, name string) []string {
	val, _, err := key.GetStringsValue(name)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			slog.Warn("unexpected error reading REG_MULTI_SZ", "name", name, "error", err)
		}
		return nil
	}
	return val
}

// readRegistryVaultTokenSockets reads vault.token_socket from the open Vault
// policy key: a TokenSockets REG_MULTI_SZ if present — including an
// explicitly empty one, which means "disabled" and must not be confused
// with an absent value — else a legacy TokenSocket REG_SZ read through
// ExpandLegacyScalar (the default pair when it names the pre-list default,
// otherwise the one pattern the operator wrote). Returns nil (not an empty,
// non-nil slice) only when
// neither value is present, so the caller's nil-means-absent convention
// (config.SocketList) round-trips through the registry the same way it does
// through YAML.
//
// Presence of TokenSockets has to be checked independently of its content:
// GetStringsValue decodes a zero-byte REG_MULTI_SZ to a nil []string, the
// same nil a missing value also produces, so readRegMultiString alone
// cannot tell "explicitly empty" from "absent". GetValue(name, nil) can —
// with no destination buffer the underlying RegQueryValueEx still succeeds
// (it just reports the required size) whenever the value exists, and fails
// with ErrNotExist only when it does not, regardless of the value's length
// or type.
//
// TODO(pre-1.0, #172): drop the REG_SZ fallback.
func readRegistryVaultTokenSockets(vk registry.Key) []string {
	if _, _, err := vk.GetValue("TokenSockets", nil); err == nil {
		if v := readRegMultiString(vk, "TokenSockets"); v != nil {
			return v
		}
		// Present but empty (or an unexpected type readRegMultiString
		// already warned about): "explicitly empty" wins over the legacy
		// fallback below rather than reading it as absent.
		return []string{}
	}
	if legacy, ok := readRegString(vk, "TokenSocket"); ok && legacy != "" {
		// ExpandLegacyScalar, not []string{legacy}: the pre-list default read
		// literally would leave a host unable to find its forward once the
		// workstation renames it to the per-hostname path. See its godoc.
		return ExpandLegacyScalar(legacy)
	}
	return nil
}

// readRegistryEnrolments reads enrolments from the Enrolments subkey under
// the given basePath. Each enrolment is a named subkey containing an Engine
// value and optional Settings subkey.
// Returns (nil, nil) if the Enrolments key does not exist.
func readRegistryEnrolments(root registry.Key, basePath string) (map[string]Enrolment, error) {
	enrolPath := basePath + `\Enrolments`
	key, err := registry.OpenKey(root, enrolPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open Enrolments key at %s: %w", enrolPath, err)
	}
	defer key.Close()

	info, err := key.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat Enrolments key: %w", err)
	}

	names, err := key.ReadSubKeyNames(int(info.SubKeyCount))
	if err != nil {
		return nil, fmt.Errorf("enumerate enrolment subkeys: %w", err)
	}

	enrolments := make(map[string]Enrolment, len(names))
	for _, name := range names {
		enrolment, err := readSingleEnrolment(root, basePath, name)
		if err != nil {
			return nil, fmt.Errorf("read enrolment %q: %w", name, err)
		}
		enrolments[name] = enrolment
	}
	return enrolments, nil
}

// readSingleEnrolment reads a single enrolment from the registry.
// The basePath parameter is the registry path containing the Enrolments
// subkey (e.g. registryPolicyPath). The name is the enrolment subkey name.
func readSingleEnrolment(root registry.Key, basePath, name string) (Enrolment, error) {
	path := basePath + `\Enrolments\` + name
	key, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		return Enrolment{}, err
	}
	defer key.Close()

	enrolment := Enrolment{}
	enrolment.Engine, _ = readRegString(key, "Engine")
	enrolment.HelpText, _ = readRegString(key, "HelpText")

	// Read optional Settings subkey, recursing into any nested subkeys
	// so engines like "copy" with structured settings (e.g. settings.from
	// → mount/path) round-trip cleanly through reg-export → reg-import.
	settingsPath := path + `\Settings`
	settings, err := readRegistrySettingsBlock(root, settingsPath)
	if err != nil {
		return Enrolment{}, err
	}
	if len(settings) > 0 {
		enrolment.Settings = settings
	}

	return enrolment, nil
}

// readRegistryAgentKeys reads the ordered SSH-agent key sources from
// Agent\Keys under the given root. Each source is a subkey named after its
// zero-based list index; the names are sorted numerically so the slice is
// rebuilt in the order the YAML/.reg encoded it. A non-integer subkey name is
// a hard error — the renderer only ever emits numeric indices, so anything
// else means hand-edited or foreign input and silently reordering (or
// dropping) it would change which key the agent presents.
// Returns (nil, nil) when the Agent\Keys key does not exist. basePath is the
// registry path containing the Agent subkey (registryPolicyPath in production;
// a temporary path under HKCU in tests).
//
// The numeric-sort-with-reject logic here is a twin of
// regfile.sortAgentKeyNames (internal/regfile/parse.go). They can't share code
// — this file is //go:build windows, regfile is platform-neutral — so keep the
// two in lockstep when the ordering contract changes.
func readRegistryAgentKeys(root registry.Key, basePath string) ([]AgentKeySource, error) {
	keysPath := basePath + `\Agent\Keys`
	key, err := registry.OpenKey(root, keysPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open Agent\\Keys key at %s: %w", keysPath, err)
	}
	defer key.Close()

	info, err := key.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat Agent\\Keys key: %w", err)
	}

	names, err := key.ReadSubKeyNames(int(info.SubKeyCount))
	if err != nil {
		return nil, fmt.Errorf("enumerate agent key subkeys: %w", err)
	}

	type idx struct {
		name string
		n    int
	}
	parsed := make([]idx, 0, len(names))
	for _, name := range names {
		n, err := strconv.Atoi(name)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("agent key subkey %q under HKLM\\%s is not a non-negative integer index", name, keysPath)
		}
		parsed = append(parsed, idx{name: name, n: n})
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].n < parsed[j].n })

	sources := make([]AgentKeySource, 0, len(parsed))
	for _, p := range parsed {
		src, err := readSingleAgentKey(root, keysPath+`\`+p.name)
		if err != nil {
			return nil, fmt.Errorf("read agent key %q: %w", p.name, err)
		}
		sources = append(sources, src)
	}
	return sources, nil
}

// readSingleAgentKey reads one AgentKeySource from its registry subkey.
func readSingleAgentKey(root registry.Key, path string) (AgentKeySource, error) {
	key, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		return AgentKeySource{}, err
	}
	defer key.Close()

	src := AgentKeySource{}
	src.Source, _ = readRegString(key, "Source")
	src.PathPrefix, _ = readRegString(key, "PathPrefix")
	src.Mount, _ = readRegString(key, "Mount")
	src.Role, _ = readRegString(key, "Role")
	src.TTL, _ = readRegString(key, "TTL")
	if v := readRegDWORD(key, "EphemeralKey"); v != nil {
		src.EphemeralKey = *v != 0
	}
	// readRegMultiString returns nil for both an absent and an empty
	// REG_MULTI_SZ. Unlike the regfile parser (which preserves the
	// `principals: []` vs absent distinction for .reg round-trip fidelity),
	// the live loader doesn't need it: nil and []string{} both mean "no
	// principals" to the agent, which substitutes the role's defaults. This
	// matches how the existing OAuth Scopes registry read already behaves.
	src.Principals = readRegMultiString(key, "Principals")
	return src, nil
}

// readRegistrySettingsBlock reads scalar values directly under keyPath
// and recursively reads any subkeys as nested map[string]any entries.
// Returns nil (no error) when the key does not exist; returns an empty
// map when the key exists but contains no values or subkeys.
func readRegistrySettingsBlock(root registry.Key, keyPath string) (map[string]any, error) {
	sk, err := registry.OpenKey(root, keyPath, registry.READ)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open settings key at %s: %w", keyPath, err)
	}
	defer sk.Close()

	info, err := sk.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat settings key: %w", err)
	}

	out := make(map[string]any)

	if info.ValueCount > 0 {
		names, err := sk.ReadValueNames(int(info.ValueCount))
		if err != nil {
			return nil, fmt.Errorf("read settings value names: %w", err)
		}
		for _, vname := range names {
			// Registry value names are case-insensitive on Windows;
			// engines compare keys lowercase (e.g. "client_id"), so
			// normalize before storing.
			settingKey := strings.ToLower(vname)
			_, valtype, _ := sk.GetValue(vname, nil)
			switch valtype {
			case registry.SZ, registry.EXPAND_SZ:
				if s, ok := readRegString(sk, vname); ok {
					out[settingKey] = s
				}
			case registry.MULTI_SZ:
				if ms := readRegMultiString(sk, vname); ms != nil {
					vals := make([]any, len(ms))
					for i, v := range ms {
						vals[i] = v
					}
					out[settingKey] = vals
				}
			}
		}
	}

	if info.SubKeyCount > 0 {
		subnames, err := sk.ReadSubKeyNames(int(info.SubKeyCount))
		if err != nil {
			return nil, fmt.Errorf("read settings subkey names: %w", err)
		}
		for _, sub := range subnames {
			nested, err := readRegistrySettingsBlock(root, keyPath+`\`+sub)
			if err != nil {
				return nil, err
			}
			out[strings.ToLower(sub)] = nested
		}
	}

	return out, nil
}
