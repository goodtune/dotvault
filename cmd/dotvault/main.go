package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/goodtune/dotvault/internal/agent"
	"github.com/goodtune/dotvault/internal/auth"
	"github.com/goodtune/dotvault/internal/clientcert"
	"github.com/goodtune/dotvault/internal/config"
	"github.com/goodtune/dotvault/internal/enrol"
	"github.com/goodtune/dotvault/internal/events"
	"github.com/goodtune/dotvault/internal/loginsuppress"
	"github.com/goodtune/dotvault/internal/notify"
	"github.com/goodtune/dotvault/internal/observability"
	"github.com/goodtune/dotvault/internal/passwd"
	"github.com/goodtune/dotvault/internal/paths"
	"github.com/goodtune/dotvault/internal/peer"
	"github.com/goodtune/dotvault/internal/regfile"
	"github.com/goodtune/dotvault/internal/remoteconfig"
	"github.com/goodtune/dotvault/internal/sshfwd"
	"github.com/goodtune/dotvault/internal/sync"
	"github.com/goodtune/dotvault/internal/tokenwatch"
	"github.com/goodtune/dotvault/internal/tray"
	"github.com/goodtune/dotvault/internal/uds"
	"github.com/goodtune/dotvault/internal/vault"
	"github.com/goodtune/dotvault/internal/web"
	vaultapi "github.com/hashicorp/vault/api"
	"github.com/pkg/browser"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// version is injected at build time via -ldflags "-X main.version=...".
// Release tags are v-prefixed (v0.19.0) for Go-module consumption, but this
// value is the v-stripped semantic version (0.19.0): GoReleaser's {{.Version}}
// strips it and the Makefile strips it via sed, so it stays consistent across
// local and release builds. Every consumer (the version command, /api/v1/status,
// the OTel service.version attribute, the tray tooltip) re-emits it verbatim and
// must not assume or add a leading v.
var version = "dev"

var (
	flagConfig       string
	flagLogLevel     string
	flagLogFormat    string
	flagDryRun       bool
	flagRegOutput    string
	flagRegASCII     bool
	flagRegRegedit   bool
	flagImportOutput string
)

func main() {
	gui := isGUIBinary(os.Args[0])

	rootCmd := &cobra.Command{
		Use:   "dotvault",
		Short: "Vault-to-file secret synchronisation daemon",
		Long: `dotvault synchronises Vault KVv2 secrets into local config files.

Run with no subcommand prints this help. Use "dotvault run" to start the
long-lived daemon, "dotvault login-check" to validate (and optionally
renew) the cached token on an interactive login, "dotvault login" to
force a fresh login flow, or "dotvault enrol" to drive a credential
enrolment flow from the terminal.`,
		// Cobra's default RunE for a command with no Run/RunE prints help
		// when called bare, which is what we want — explicitly running the
		// daemon now requires `dotvault run`. The GUI-subsystem variant
		// (dotvaultw.exe) is wired below to default to the daemon instead,
		// because it's launched by double-click and has no console to show
		// help on.
		SilenceUsage: true,
	}
	if gui {
		rootCmd.RunE = runDaemon
	}

	rootCmd.PersistentFlags().StringVar(&flagConfig, "config", "", "override system config path (refused when a system config is present unless it sets bypass_system_config: true)")
	rootCmd.PersistentFlags().StringVar(&flagLogLevel, "log-level", "info", "log level (debug, info, warn, error)")
	rootCmd.PersistentFlags().StringVar(&flagLogFormat, "log-format", "auto", "log format (auto, text, json); auto picks text on TTY, json otherwise")
	rootCmd.PersistentFlags().BoolVar(&flagDryRun, "dry-run", false, "show what would change without writing")

	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run daemon in foreground",
		RunE:  runDaemon,
	}
	// --once on the daemon means "do one sync and exit" — keep it as a
	// subcommand-scoped flag so it doesn't pollute the global flag list.
	runCmd.Flags().Bool("once", false, "run one sync cycle and exit")

	rootCmd.AddCommand(
		runCmd,
		&cobra.Command{
			Use:   "sync",
			Short: "Run one sync cycle and exit",
			RunE:  runSync,
		},
		&cobra.Command{
			Use:   "login",
			Short: "Run the configured Vault login flow (always fresh)",
			Long: `Run the configured Vault login flow, ignoring any cached token.
Equivalent to "vault login -address <vault.address> -method <vault.auth_method>"
but driven by dotvault's loaded configuration (YAML or Group Policy).`,
			RunE: runLogin,
		},
		newLoginCheckCmd(),
		&cobra.Command{
			Use:   "status",
			Short: "Show auth and sync status",
			RunE:  runStatus,
		},
		newEnrolCmd(),
		newKVCmd(),
		newBrowseCmd(),
		newNotifyCmd(),
		newClipboardCmd(),
		newSSHCmd(),
		newVersionCmd(),
		newRegExportCmd(),
		newRegImportCmd(),
	)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func setupLogging() {
	var level slog.Level
	switch flagLogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}

	// --log-format forces a specific handler regardless of TTY state.
	// "auto" preserves the historical behaviour (text on TTY, JSON
	// otherwise) so existing systemd units and shell wrappers keep
	// working unchanged. Unknown values exit non-zero rather than
	// silently falling back to auto, so a typo in a system unit or
	// shell wrapper surfaces immediately instead of producing
	// surprising log output.
	useJSON := false
	switch strings.ToLower(flagLogFormat) {
	case "json":
		useJSON = true
	case "text":
		useJSON = false
	case "auto", "":
		useJSON = !isStderrTerminal()
	default:
		fmt.Fprintf(os.Stderr, "dotvault: invalid --log-format %q (want auto, text, or json)\n", flagLogFormat)
		os.Exit(2)
	}

	var handler slog.Handler
	if useJSON {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	} else {
		handler = slog.NewTextHandler(os.Stderr, opts)
	}
	// Mirror every record to the OTel LoggerProvider alongside stderr.
	// Safe to wrap unconditionally: before observability.Init runs (and
	// whenever observability is disabled) the global provider is the
	// OTel no-op implementation, so this costs a couple of interface
	// calls per log line and emits nothing — no cfg.Observability.Enabled
	// check needed here, matching the package's existing no-op-backed
	// convention. See internal/observability.NewSlogHandler.
	handler = observability.NewSlogHandler(handler)
	slog.SetDefault(slog.New(handler))
}

// newVersionCmd builds the `dotvault version` command. The default form
// prints the version string; pass --json for a machine-readable form
// the OTel collector (and other tooling) can use to pin resource
// attributes deterministically.
func newVersionCmd() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run: func(cmd *cobra.Command, args []string) {
			if jsonOut {
				// Explicit struct so JSON field order is fixed
				// (version, service, go_version, os, arch) rather
				// than the alphabetical order encoding/json
				// applies to maps — easier to grep and copy/paste
				// for OTel resource attribute pipelines.
				type versionInfo struct {
					Version   string `json:"version"`
					Service   string `json:"service"`
					GoVersion string `json:"go_version"`
					OS        string `json:"os"`
					Arch      string `json:"arch"`
				}
				_ = json.NewEncoder(os.Stdout).Encode(versionInfo{
					Version:   version,
					Service:   "dotvault",
					GoVersion: runtime.Version(),
					OS:        runtime.GOOS,
					Arch:      runtime.GOARCH,
				})
				return
			}
			fmt.Println(version)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit version metadata as JSON")
	return cmd
}

// loadConfig loads the effective configuration — the local base merged with
// the remote overlay when remote_config is configured — and returns it
// alongside the path it was loaded from, so callers can reuse the same string
// for the loaded config and any subsequent reference (reload, log attribute,
// status output). It applies the --config override policy via
// resolveConfigSource.
func loadConfig() (*config.Config, string, error) {
	cfg, path, _, err := loadConfigRemote()
	return cfg, path, err
}

// loadConfigRemote is loadConfig with the remote-fetch status function
// exposed, for callers that surface the overlay state (dotvault status).
// The status func returns nil until a remote URL is configured and a fetch
// has been attempted. One-shot commands have no long-lived context to thread
// through, so the fetch runs under context.Background() bounded by the
// fetcher's own HTTP timeout.
func loadConfigRemote() (*config.Config, string, func() *remoteconfig.Status, error) {
	load, path, err := resolveConfigSource()
	if err != nil {
		return nil, path, nil, err
	}
	merged, status := withRemote(context.Background(), load)
	// One-shot commands load once, so they stay strict: a user whose own file
	// is broken should be told, not silently given the policy defaults.
	overlaid, _ := withUserOverlay(merged)
	cfg, err := overlaid()
	return cfg, path, status, err
}

// wrapValidateErr wraps a validation failure with the source-attributing
// prefix the pre-overlay LoadSystem used: registry-managed (GPO) configs say
// "validate registry config" so Windows troubleshooting keeps pointing at
// the right surface.
func wrapValidateErr(cfg *config.Config, err error) error {
	if err == nil {
		return nil
	}
	if cfg.Managed {
		return fmt.Errorf("validate registry config: %w", err)
	}
	return fmt.Errorf("validate config: %w", err)
}

// loadConfigLocalOnly loads and validates the local base configuration
// without ever touching the network, even when remote_config is set. Used by
// login and login-check: both consume only the local-only vault section, and
// login-check runs in shell-startup paths where a remote fetch's latency
// budget is unacceptable.
func loadConfigLocalOnly() (*config.Config, string, error) {
	load, path, err := resolveConfigSource()
	if err != nil {
		return nil, path, err
	}
	cfg, err := load()
	if err != nil {
		return nil, path, err
	}
	if err := wrapValidateErr(cfg, cfg.Validate()); err != nil {
		return nil, path, err
	}
	return cfg, path, nil
}

// withRemote wraps a raw config loader with the remote-config overlay
// pipeline: parse base → fetch the remote partial (ETag-cached, fail-open) →
// merge → validate the merged result. When no remote URL is configured the
// wrapper just validates the base, so every subcommand funnels through one
// validation path.
//
// ctx bounds the fetches issued by the returned loader: the daemon passes
// its lifetime context so an in-flight fetch is cancelled on shutdown
// instead of running out the HTTP timeout; one-shot commands pass
// context.Background().
//
// One Fetcher persists across loader calls (the daemon's reload loop reuses
// the closure every tick) so the conditional-GET state survives; it is
// rebuilt only if the base's remote_config section itself changes. Fetch
// failures never abort the load — the fetcher resolves down its fail-open
// ladder (fresh → cache → base-only) — but local misconfiguration surfaced
// by remoteconfig.New (unreadable ca_cert) is a hard error.
func withRemote(ctx context.Context, load func() (*config.Config, error)) (func() (*config.Config, error), func() *remoteconfig.Status) {
	var fetcher atomic.Pointer[remoteconfig.Fetcher]
	// noRules latches the zero-rules warning so it fires on entering the
	// state rather than on every refresh tick.
	var noRules atomic.Bool

	loader := func() (*config.Config, error) {
		cfg, err := load()
		if err != nil {
			return nil, err
		}
		var remoteSource string
		if cfg.RemoteConfig.URL == "" {
			// A reload that cleared the overlay also drops the fetcher:
			// status reporting stops (the web status block disappears) and
			// a later re-enable starts from fresh conditional-GET state.
			fetcher.Store(nil)
		} else {
			// Enforce the section's trust-boundary rules (https unless
			// loopback, no userinfo, header hygiene) BEFORE any network
			// I/O. The base is deliberately loaded raw, and full validation
			// only runs after the merge — without this gate a misconfigured
			// remote_config block would trigger a fetch the validator was
			// about to reject.
			if err := cfg.RemoteConfig.Validate(); err != nil {
				return nil, wrapValidateErr(cfg, err)
			}
			f := fetcher.Load()
			if f == nil || !reflect.DeepEqual(f.Config(), cfg.RemoteConfig) {
				nf, ferr := remoteconfig.New(cfg.RemoteConfig, version)
				if ferr != nil {
					return nil, fmt.Errorf("remote config: %w", ferr)
				}
				fetcher.Store(nf)
				f = nf
			}
			partial, ferr := f.Fetch(ctx)
			if ferr != nil {
				return nil, fmt.Errorf("remote config: %w", ferr)
			}
			config.ApplyPartial(cfg, partial)
			remoteSource = f.Status().Source
		}
		if err := wrapValidateErr(cfg, cfg.Validate()); err != nil {
			return nil, err
		}
		// Zero rules after the merge means the remote document (or the
		// cached copy, or nothing at all on the fail-open ladder) supplied
		// none. Warned here rather than in Validate because this is the
		// only loader that actually consulted the remote service; every
		// local-only caller would otherwise report a fetch it never made.
		//
		// Warned on the transition into the empty state, not on every
		// load: the daemon's refresh loop reuses this closure each tick,
		// and an idle daemon repeating one fact forever is noise. A
		// one-shot command builds a fresh closure, so it still warns once.
		empty := cfg.RemoteConfig.URL != "" && len(cfg.Rules) == 0
		if empty && !noRules.Swap(true) {
			slog.Warn("no sync rules after merging remote config; the remote config service supplied none",
				"url", cfg.RemoteConfig.URL, "source", remoteSource)
		} else if !empty && noRules.Swap(false) && cfg.RemoteConfig.URL != "" {
			slog.Info("sync rules received from remote config", "rules", len(cfg.Rules))
		}
		return cfg, nil
	}
	status := func() *remoteconfig.Status {
		f := fetcher.Load()
		if f == nil {
			return nil
		}
		s := f.Status()
		return &s
	}
	return loader, status
}

// refreshDeps carries the running subsystems the daemon's config-refresh
// loop fans changes out to. web and enrolManager are optional: web is nil
// outside web mode, enrolManager is nil outside CLI-interactive mode.
type refreshDeps struct {
	load     func() (*config.Config, error)
	interval time.Duration
	initial  *config.Config
	// initialStatic is the static-section snapshot taken at startup,
	// before the daemon scrubs observability.headers from its long-lived
	// config. The loop compares each reload against it to warn when a
	// change cannot be applied without a restart.
	initialStatic staticSections
	// reload delivers manual reload requests (SIGHUP on Unix, the tray's
	// "Reload config" entry on Windows) that run a refresh pass
	// immediately instead of waiting for the next tick. A nil channel is
	// fine — it just never fires.
	reload         <-chan struct{}
	engine         *sync.Engine
	refreshManager *enrol.RefreshManager
	watchManager   *enrol.WatchManager
	web            *web.Server
	enrolManager   *enrol.Manager
	// sshRegistry is set only when the managed-SSH-forward subsystem is
	// running (see startSSHForwards). Nil whenever the daemon started
	// without it — agent.enabled false, or neither a local API socket nor
	// the web UI configured — in which case the loop skips both the
	// ssh.yaml resync and the SSH-config-section dynamic update below. The
	// loop calls Registry.Resync rather than sshfwd.Load + Manager.Reconcile
	// directly, so ssh.yaml's read-reconcile pair is always serialised
	// against a concurrent Registry.Add/Patch/Remove under the same lock —
	// see Resync's doc comment.
	sshRegistry *sshfwd.Registry
}

// staticSections snapshots the config sections the daemon cannot apply
// in-place: they configure subsystems constructed once at startup (the Vault
// client, the web listener, the local API socket, the SSH agent, the mounted
// filesystem, the OTel SDK). The refresh loop
// diffs them only to tell the operator a restart is needed. remote_config is
// deliberately NOT here: the withRemote loader rebuilds the overlay fetcher
// whenever the section changes and the refresh loop re-derives its cadence
// each pass, so the section applies live like the other dynamic sections.
// Observability headers are reduced to a digest rather than retained: the
// values carry OTLP bearer tokens that the daemon deliberately scrubs from
// its long-lived config after the OTel SDK consumes them, and a comparison
// snapshot must not reintroduce them into the heap.
type staticSections struct {
	Vault         config.VaultConfig
	Web           config.WebConfig
	Agent         config.AgentConfig
	API           config.APIConfig
	FUSE          config.FUSEConfig
	Docker        config.DockerConfig
	ClientCert    config.ClientCertConfig
	Browser       config.BrowserConfig
	Observability config.ObservabilityConfig
	HeadersDigest [sha256.Size]byte
	Bypass        bool
}

func staticSectionsOf(c *config.Config) staticSections {
	s := staticSections{
		Vault:         c.Vault,
		Web:           c.Web,
		Agent:         c.Agent,
		API:           c.API,
		FUSE:          c.FUSE,
		Docker:        c.Docker,
		ClientCert:    c.ClientCert,
		Browser:       c.Browser,
		Observability: c.Observability,
		HeadersDigest: digestObservabilityHeaders(c.Observability),
		Bypass:        c.BypassSystemConfig,
	}
	s.Observability.Headers = nil
	s.Observability.Metrics.Headers = nil
	s.Observability.Logs.Headers = nil
	return s
}

// headerDigestSalt is a per-process random value mixed into every header
// digest. Digests are only ever compared against digests computed in the
// same process, so the salt costs nothing — and it makes a digest recovered
// from a heap or core dump useless for offline confirmation of guessed
// header values.
var headerDigestSalt = func() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// An unsalted digest is still correct for the same-process
		// equality comparison this exists for.
		return nil
	}
	return b
}()

// digestObservabilityHeaders reduces every header map the observability
// section can carry — the shared one plus the per-signal metrics/logs
// overrides — to a single digest for the static-section comparison. Each
// map is domain-separated by a label so moving a header between maps (a
// real config change: it redirects which backend receives the token)
// changes the digest even though the multiset of key/value pairs did not.
func digestObservabilityHeaders(o config.ObservabilityConfig) [sha256.Size]byte {
	d := sha256.New()
	var lenBuf [8]byte
	writeString := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		d.Write(lenBuf[:])
		d.Write([]byte(s))
	}
	for _, part := range []struct {
		label   string
		headers map[string]string
	}{
		{"shared", o.Headers},
		{"metrics", o.Metrics.Headers},
		{"logs", o.Logs.Headers},
	} {
		writeString(part.label)
		sub := digestHeaders(part.headers)
		d.Write(sub[:])
	}
	var out [sha256.Size]byte
	copy(out[:], d.Sum(nil))
	return out
}

// digestHeaders hashes a header map deterministically (sorted keys, each
// key and value length-prefixed so no delimiter can be forged by the
// content) so two snapshots can be compared for equality without either
// retaining the header values. An empty or nil map digests to the zero
// value.
func digestHeaders(h map[string]string) [sha256.Size]byte {
	if len(h) == 0 {
		return [sha256.Size]byte{}
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	d := sha256.New()
	d.Write(headerDigestSalt)
	var lenBuf [8]byte
	writeString := func(s string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		d.Write(lenBuf[:])
		d.Write([]byte(s))
	}
	for _, k := range keys {
		writeString(k)
		writeString(h[k])
	}
	var out [sha256.Size]byte
	copy(out[:], d.Sum(nil))
	return out
}

// changedStaticSections names the static config sections that differ between
// two snapshots, using their YAML section names so the warning reads back to
// the file the operator just edited.
func changedStaticSections(a, b staticSections) []string {
	var out []string
	if !reflect.DeepEqual(a.Vault, b.Vault) {
		out = append(out, "vault")
	}
	if !reflect.DeepEqual(a.Web, b.Web) {
		out = append(out, "web")
	}
	if !reflect.DeepEqual(a.Agent, b.Agent) {
		out = append(out, "agent")
	}
	if !reflect.DeepEqual(a.API, b.API) {
		out = append(out, "api")
	}
	if !reflect.DeepEqual(a.FUSE, b.FUSE) {
		out = append(out, "fuse")
	}
	if !reflect.DeepEqual(a.Docker, b.Docker) {
		out = append(out, "docker")
	}
	if !reflect.DeepEqual(a.ClientCert, b.ClientCert) {
		out = append(out, "client_cert")
	}
	if !reflect.DeepEqual(a.Browser, b.Browser) {
		out = append(out, "browser")
	}
	if !reflect.DeepEqual(a.Observability, b.Observability) || a.HeadersDigest != b.HeadersDigest {
		out = append(out, "observability")
	}
	if a.Bypass != b.Bypass {
		out = append(out, "bypass_system_config")
	}
	return out
}

// runConfigRefresh re-runs the daemon's config loader on a fixed tick — the
// loader performs the remote overlay's conditional GET internally, so an
// unchanged remote document costs one cheap 304 — and applies dynamic-section
// changes to the running daemon: enrolments fan out to the enrolment manager
// (CLI), the refresh/watch managers, and the web enrolment runner; rules and
// the sync interval go to the sync engine and the web server's snapshots.
// A manual reload request (SIGHUP, tray) runs the same pass immediately.
// remote_config changes also apply live: the withRemote loader rebuilds the
// overlay fetcher when the section changes, and the loop re-derives its own
// tick cadence (explicit remote_config.refresh_interval, else the sync
// interval) after every pass. Static sections (vault, web, agent,
// observability, and the top-level bypass_system_config flag) are applied
// only at startup; when a reload finds them changed the loop warns that a
// restart is required rather than half-applying them.
func runConfigRefresh(ctx context.Context, d refreshDeps) {
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()

	lastEnrolments := d.initial.Enrolments
	lastRules := d.initial.Rules
	lastInterval := d.initial.Sync.Interval
	lastCadence := d.interval
	lastStatic := d.initialStatic
	lastSSH := d.initial.SSH

	refresh := func() {
		reloaded, err := d.load()
		if err != nil {
			observability.RecordConfigReload(ctx, "error")
			slog.Warn("config reload failed", "error", err)
			return
		}

		changed := false

		if !reflect.DeepEqual(reloaded.Enrolments, lastEnrolments) {
			// All-or-nothing: when the web runner is busy with a
			// running enrolment the whole enrolment update is
			// deferred (lastEnrolments stays put), so the next tick
			// retries every consumer together rather than leaving
			// the managers and the web runner disagreeing.
			if d.web != nil && !d.web.UpdateEnrolments(ctx, reloaded.Enrolments) {
				slog.Info("enrolment config changed but an enrolment is running; deferring update to next tick")
			} else {
				changed = true
				slog.Info("enrolments config changed, re-checking")
				if d.enrolManager != nil {
					d.enrolManager.UpdateConfig(reloaded.Enrolments)
				}
				d.refreshManager.UpdateConfig(reloaded.Enrolments)
				d.watchManager.UpdateConfig(reloaded.Enrolments)
				lastEnrolments = reloaded.Enrolments
			}
		}

		rulesChanged := !reflect.DeepEqual(reloaded.Rules, lastRules)
		intervalChanged := reloaded.Sync.Interval != lastInterval
		if rulesChanged || intervalChanged {
			changed = true
			d.engine.UpdateConfig(reloaded.Rules, reloaded.Sync.Interval)
			if d.web != nil {
				d.web.UpdateDynamicConfig(reloaded.Rules, reloaded.Sync)
			}
			lastRules = reloaded.Rules
			lastInterval = reloaded.Sync.Interval
		}

		// Re-derive this loop's own cadence from the reloaded config,
		// mirroring the startup rule: an explicit
		// remote_config.refresh_interval wins, else the sync interval.
		// This keeps remote_config fully dynamic — the withRemote loader
		// already rebuilds the overlay fetcher when the section changes,
		// so the cadence was the only piece pinned at startup.
		cadence := reloaded.Sync.Interval
		if reloaded.RemoteConfig.RefreshInterval > 0 {
			cadence = reloaded.RemoteConfig.RefreshInterval
		}
		if cadence > 0 && cadence != lastCadence {
			changed = true
			ticker.Reset(cadence)
			lastCadence = cadence
		}

		// The managed-SSH-forward subsystem, when running, applies two
		// independent things on every pass: the ssh.yaml remotes list (a
		// hand-edit, or an API mutation that raced this tick) and the
		// admin-owned SSH config section (CAs, insecure flag), which is
		// dynamic — see TestStaticSectionsCoverConfig — and reaches every
		// future connection attempt via updateSSHPolicyConfig's atomic
		// value rather than anything captured at startup.
		//
		// The ssh.yaml side goes through Registry.Resync, not a direct
		// sshfwd.Load + Manager.Reconcile: Resync takes the same write lock
		// Add/Patch/Remove hold across their own Load->Save->Reconcile, so a
		// concurrent API mutation can never be raced and then reverted by
		// this tick reconciling a file read before the mutation's Save. The
		// SSH-config-section update below does go through the Manager's
		// (well, the package-level atomic's) own synchronisation, since it
		// touches no file.
		if d.sshRegistry != nil {
			if !reflect.DeepEqual(reloaded.SSH, lastSSH) {
				changed = true
				slog.Info("ssh config section changed, applying to future connection attempts")
				updateSSHPolicyConfig(reloaded.SSH)
				lastSSH = reloaded.SSH
			}
			if err := d.sshRegistry.Resync(ctx); err != nil {
				slog.Warn("failed to resync managed SSH forwards from ssh.yaml", "error", err)
			}
		}

		// Static sections can't be applied in place, so a change is a
		// warning, not an application. The diff is always taken against
		// initialStatic — the configuration the running subsystems were
		// actually built from — so it names exactly what a restart would
		// change; lastStatic only deduplicates, keeping it one message
		// per edit rather than one per tick. An edit that reverts the
		// file back to the running configuration logs an all-clear
		// instead of a false restart-required warning.
		if reloadedStatic := staticSectionsOf(reloaded); !reflect.DeepEqual(reloadedStatic, lastStatic) {
			if sections := changedStaticSections(d.initialStatic, reloadedStatic); len(sections) > 0 {
				slog.Warn("static configuration sections changed; restart the daemon to apply them",
					"sections", strings.Join(sections, ", "))
			} else {
				slog.Info("static configuration sections match the running configuration again; restart no longer needed")
			}
			lastStatic = reloadedStatic
		}

		if changed {
			observability.RecordConfigReload(ctx, "applied")
		} else {
			observability.RecordConfigReload(ctx, "no_change")
		}

		// CLI mode keeps its historical behaviour: re-check enrolments
		// every tick and trigger a sync when something newly enrolled.
		if d.enrolManager != nil {
			if ok, err := d.enrolManager.CheckAll(ctx); err != nil {
				slog.Warn("enrolment check failed", "error", err)
			} else if ok {
				d.engine.TriggerSync()
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		case <-d.reload:
			slog.Info("manual config reload requested, re-reading configuration")
			refresh()
		}
	}
}

// resolveConfigSource decides where configuration is loaded from and returns
// a loader closure plus the path it reads. Both the initial load and the
// daemon's periodic enrolment reload call the returned closure, so they always
// agree on the source — and on a single resolved path, since
// paths.SystemConfigPath on Linux consults XDG_CONFIG_DIRS via os.Stat and two
// back-to-back calls can disagree if the filesystem changes between them.
//
// The returned loader parses but does NOT validate (LoadSystemRaw/LoadRaw):
// validation belongs to the merged result, after the remote overlay is
// applied. Callers wrap the loader via withRemote (or validate explicitly,
// as loadConfigLocalOnly does) rather than consuming it directly.
//
// Without --config the loader uses the normal system source (Windows GPO
// registry, else the system YAML file). With --config the override is honoured
// only when config.SystemConfigBypass allows it — i.e. there is no system-wide
// config, or the system-wide config set bypass_system_config: true. Otherwise
// the override is refused so a managed machine can't be pointed at an arbitrary
// config from the command line.
func resolveConfigSource() (func() (*config.Config, error), string, error) {
	systemPath := paths.SystemConfigPath()
	if flagConfig == "" {
		return func() (*config.Config, error) { return config.LoadSystemRaw(systemPath) }, systemPath, nil
	}

	// Capture the override path in a local so the loader closure (reused by the
	// daemon's reload loop) can never diverge from the resolved path if the
	// global flagConfig is mutated later — by a subcommand, a test, or a future
	// refactor.
	override := flagConfig

	allowed, err := config.SystemConfigBypass(systemPath)
	if err != nil {
		return nil, override, fmt.Errorf("check --config override policy: %w", err)
	}
	if !allowed {
		// SystemConfigBypass surfaces permission-related fail-closed reasons
		// (writable / unverifiable system config) as errors handled above, so
		// reaching here means the system config simply did not opt in.
		return nil, override, fmt.Errorf(
			"--config override (%s) is refused: a system-wide configuration is present and does not permit it. "+
				"Allow overrides on this machine by setting bypass_system_config: true in the system config "+
				"(BypassSystemConfig=1 in its Group Policy registry equivalent)", override)
	}
	// Override allowed: load the file directly, deliberately bypassing the
	// registry (LoadRaw, not LoadSystemRaw) so the override actually
	// takes effect on a GPO-managed machine that opted into the bypass.
	return func() (*config.Config, error) { return config.LoadRaw(override) }, override, nil
}

// emitConfigSourceLog surfaces a WARN OTel log record when the
// running config came from the Windows Registry (Group Policy) rather
// than the YAML file. Called from runDaemon and runSync after
// initObservability has installed the LoggerProvider — wiring this
// up in two call sites kept failing review because either could
// silently regress, so the actual emit lives behind a single helper
// the regression test in configlog_test.go pins down. The path
// parameter is the same string returned by loadConfig so the log
// attribute matches what was actually inspected.
func emitConfigSourceLog(ctx context.Context, cfg *config.Config, path string) {
	if !cfg.Managed {
		return
	}
	observability.LogRegistryConfigManaged(ctx, path)
}

// resolveTokenForMethod resolves a cached token, optionally excluding the token
// file. Methods that keep no token at rest (mtls+os) still honour DOTVAULT_TOKEN,
// which is an operator-supplied value in the process environment rather than
// something dotvault persisted — the guarantee this method makes is about what
// is written to disk, not about what an operator chooses to inject.
func resolveTokenForMethod(tokenPath string, allowFile bool) string {
	if allowFile {
		return auth.ResolveToken(tokenPath)
	}
	return auth.ReadTokenEnv()
}

func runDaemon(cmd *cobra.Command, args []string) error {
	setupLogging()

	once, _ := cmd.Flags().GetBool("once")
	if once {
		return runSync(cmd, args)
	}

	// The daemon's lifetime context is created before the config loader so
	// the remote overlay's fetches (initial load and every refresh tick) are
	// cancelled on shutdown rather than running out the HTTP timeout.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	loadBase, cfgPath, err := resolveConfigSource()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	// loadCfg is the loader the daemon holds for its lifetime: the reload
	// loop re-runs it every tick, and the remote overlay (conditional GET +
	// merge) lives inside it so reloads converge on the remote state. The
	// per-user preference overlay wraps outside it so a remote refresh can
	// never quietly undo the user's own choice.
	remoteLoad, remoteStatus := withRemote(ctx, loadBase)
	loadCfg, relaxUserOverlay := withUserOverlay(remoteLoad)
	cfg, err := loadCfg()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	// Startup accepted the user's file, so from here a later breakage in it
	// must not stop policy reaching the daemon — see withUserOverlay.
	relaxUserOverlay()
	if rs := remoteStatus(); rs != nil {
		slog.Info("remote config overlay active",
			"url", rs.URL, "source", rs.Source, "etag", rs.ETag)
	}

	// Start the systemd watchdog loop as early as possible. The loop
	// is a no-op outside systemd and when WATCHDOG_USEC/NOTIFY_SOCKET
	// are unset, so calling it unconditionally is safe. We start it
	// before Vault auth / initial sync because a slow authentication
	// or first sync would otherwise miss the watchdog window
	// (WatchdogSec=120s by default) and systemd would restart the
	// process mid-startup. sd_notify(READY=1) is still delayed until
	// after auth + initial sync further down.
	go watchdogLoop(ctx)

	obsProvider := initObservability(ctx, cfg.Observability)
	defer shutdownObservability(obsProvider)
	// Capture the observability config (including Headers) for the web
	// server before we scrub the daemon's long-lived copy below. The
	// config-download endpoint serves the effective config losslessly, so
	// it needs the live header values. A struct copy shares the underlying
	// Headers map, and the scrub below only reassigns cfg's field, so this
	// copy retains the real headers. Only consumed when web is enabled.
	obsCfgForWeb := cfg.Observability
	// Snapshot the static config sections before the scrub below so the
	// config-refresh loop can warn when a reload changes a section that
	// needs a restart. The snapshot reduces observability.headers to a
	// digest, so it does not retain the bearer tokens the scrub removes.
	initialStatic := staticSectionsOf(cfg)
	// Zero out the bearer-token map on the daemon's long-lived cfg now that
	// the SDK has consumed it. cfg lives for the daemon's full lifetime;
	// keeping Headers in the heap-resident Config struct gives a future log
	// statement, JSON encoder, or debug handler a path to exfiltrate the
	// credential. The OTel SDK keeps its own copy internally; the web
	// server (if enabled) holds obsCfgForWeb.
	cfg.Observability.Headers = nil
	cfg.Observability.Metrics.Headers = nil
	cfg.Observability.Logs.Headers = nil

	// Surface the registry-config notification through the OTel
	// LoggerProvider now that it's installed. Deliberately not
	// slog.Info'd from inside config.LoadSystem — that path runs
	// before observability.Init and would either land on stdout/stderr
	// (loud noise on every CLI invocation against a GPO-managed
	// Windows box) or be lost to the no-op global logger.
	emitConfigSourceLog(ctx, cfg, cfgPath)

	// Handle signals. SIGHUP is the daemon's reload trigger: it re-reads
	// ~/.dotvault-token immediately via the LifecycleManager (so a fresh
	// token written by `dotvault login` is picked up within seconds,
	// without waiting for the 5-minute tick — the manual counterpart to
	// the in-process inotify watcher wired in further down) AND nudges
	// the config-refresh loop to re-run the loader now instead of on its
	// next tick. Dynamic sections (rules, enrolments, sync interval)
	// apply in place; the refresh loop warns when static sections changed
	// and a restart is required. On Windows SIGHUP is not delivered; the
	// tray's "Reload config" entry drives the same two calls instead.
	//
	// lmPtr bridges the asynchronous signal goroutine (set up here, before
	// any Vault work) and the LifecycleManager (constructed only after
	// auth completes further down). A reload arriving before lm exists
	// skips the token re-read (there is no token to manage yet) but is not
	// dropped: configReloadCh is buffered, so the nudge sits pending until
	// the refresh loop starts and consumes it.
	var lmPtr atomic.Pointer[auth.LifecycleManager]
	configReloadCh := make(chan struct{}, 1)
	// reloadNow is the shared body of the daemon's manual reload triggers
	// (SIGHUP here, the tray's "Reload config" entry further down).
	reloadNow := func() {
		if lm := lmPtr.Load(); lm != nil {
			lm.Reload()
		} else {
			slog.Debug("reload requested before lifecycle manager is ready; skipping token re-read, config reload deferred")
		}
		select {
		case configReloadCh <- struct{}{}:
		default: // a reload is already pending
		}
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			switch sig {
			case syscall.SIGINT, syscall.SIGTERM:
				slog.Info("received shutdown signal", "signal", sig)
				cancel()
			case syscall.SIGHUP:
				observability.RecordSIGHUP(ctx)
				slog.Info("received SIGHUP, re-reading vault token file and reloading configuration")
				reloadNow()
			}
		}
	}()

	username, err := paths.Username()
	if err != nil {
		return fmt.Errorf("resolve username: %w", err)
	}

	vc, err := vault.NewClient(vault.Config{
		Address:       cfg.Vault.Address,
		CACert:        cfg.Vault.CACert,
		TLSSkipVerify: cfg.Vault.TLSSkipVerify,
	})
	if err != nil {
		return fmt.Errorf("create vault client: %w", err)
	}

	tokenPath := paths.VaultTokenPath()

	// One denied-token cache for the whole daemon, created before the first
	// Vault call so every stage shares one verdict: the startup reuse check,
	// the peer borrow, the headless idle loop, and (once it exists) the
	// lifecycle manager. Without the sharing, each stage would independently
	// re-present a token Vault had already rejected to an earlier one — which
	// is how an expired ~/.dotvault-token turned into a permanent stream of
	// denied lookup-self requests. See auth.TokenDenylist.
	denyList := auth.NewTokenDenylist()

	// Under mtls+os a token file found here is stale — left by plain mtls or an
	// earlier build — and must not be adopted: reuse runs BEFORE any login, so
	// otherwise the daemon would pick the stale credential up and certLogin's
	// removal would never be reached. Env and the peer socket remain valid
	// sources below; this is only about the file.
	//
	// It is deliberately NOT deleted here. Startup cannot yet know the method
	// will work: mtls+os is Windows-only, so on Linux or macOS the login fails
	// later at securestore.Open with ErrUnsupported. Deleting first would mean a
	// misconfigured host loses a perfectly good token and then cannot obtain
	// another — destroying a working credential to enforce a guarantee that
	// login was never going to reach. Removal therefore happens in certLogin, on
	// success, which is exactly the moment the guarantee is claimed for.
	// Under vault.borrow_only this exclusion does not apply even when
	// auth_method happens to be the literal "mtls+os": auth_method is
	// ignored entirely in that mode (see config.VaultConfig.BorrowOnly), so
	// there is no certLogin that will ever remove the file, and treating a
	// leftover token as unusable would only break the promised manual
	// override — see effectivePersistTokenAtRest.
	reuseFromFile := effectivePersistTokenAtRest(cfg)

	// Try to reuse an existing token before starting any auth flow.
	authenticated := false
	if token := resolveTokenForMethod(tokenPath, reuseFromFile); token != "" {
		vc.SetToken(token)
		if _, err := vc.LookupSelf(ctx); err == nil {
			slog.Info("reusing existing vault token")
			authenticated = true
		} else {
			slog.Warn("existing token invalid, proceeding to fresh auth", "error", err)
			denyList.NoteRejection(ctx, token, err)
			vc.SetToken("")
		}
	}

	// Resolve the local API socket (api.enabled) before any borrow decision:
	// it is both a surface this daemon serves and an entry the daemon must
	// exclude from its own borrow list.
	apiSocket := resolveAPISocket(cfg)

	// systemd socket activation housekeeping (Linux; no-op elsewhere). Any
	// activated fd no enabled surface will claim is drained now — accepted
	// and closed immediately, so clients fail fast — with a warning naming
	// the mismatch. Draining rather than closing our fd, because systemd
	// retains its own copy of the listener: closing ours would refuse
	// nobody, it would just leave clients hanging in a backlog no one
	// accepts. The keep list names the surfaces that claim their fds
	// themselves: the web server takes "api" when it starts (below), and
	// the SSH agent takes "agent" when its listener starts (also below).
	// The Docker volume plugin is resolved here, ahead of the drain, for
	// the same reason as the API socket: its activated fd is kept on the
	// strength of the plugin starting below, and startDockerVolumes drains
	// it itself if it cannot.
	dockerSocket, dockerVolumeDir := resolveDockerPlugin(cfg)
	uds.DrainUnclaimedActivation(activationKeepList(cfg, apiSocket, dockerSocket)...)
	borrowSockets := daemonBorrowSockets(cfg, apiSocket)

	// One pool for the daemon's lifetime: the startup borrow below, the
	// headless idle, auth.Manager and the lifecycle recovery path all share it,
	// and its watcher replaces the two per-socket tokenwatch loops that used to
	// live here and in waitForHeadlessToken. vault is a static section, so the
	// pattern set is fixed for the process lifetime and the config-refresh loop
	// needs no new plumbing.
	//
	// The OnChange hook has to reach two things that do not exist yet — the
	// headless idle's wake channel and the lifecycle manager — so it goes
	// through an indirection each of them publishes itself into once it is
	// ready. A hook that fires before either has is a no-op, which is correct:
	// there is nothing to wake.
	var peerChanged atomic.Pointer[func()]
	// peerRelay is published below, once the sync engine it triggers exists;
	// the hook only nudges it to notice a new socket sooner than its own poll.
	var peerRelay atomic.Pointer[peer.Relay]
	peerPool := newPeerPool(borrowSockets, peer.WithOnChange(func() {
		if fn := peerChanged.Load(); fn != nil {
			(*fn)()
		}
		peerRelay.Load().Kick()
	}))
	// Started once, not supervised: Watch blocks until ctx is done and returns
	// nil immediately when it has nothing watchable (a nil pool, no patterns,
	// or a platform without inotify), so a restart loop would hot-spin.
	go func() {
		if err := peerPool.Watch(ctx); err != nil {
			slog.Debug("peer socket watch ended", "error", err)
		}
	}()

	// TODO(pre-1.0, #172): remove with peermigrate.go.
	//
	// A borrow that lands on the pre-0.34 shared default socket is the one
	// moment this host can tell the workstation to rename its forward — it is
	// reaching us through that very forward, and the PATCH it sends is the
	// request `dotvault ssh edit --socket` already makes. Wrap the pool rather
	// than teaching internal/peer about it: the lifecycle manager and
	// internal/auth borrow through the Borrower seam and never see a path, so
	// the wrapper is the only place that observes which member answered.
	//
	// Expanded through paths.ExpandHome, the same function NewPool expands its
	// patterns with, because the whole migration hinges on that string being
	// byte-identical to the member path Borrow reports.
	var migrator *peerMigrator
	if oldDefault, err := paths.ExpandHome(legacyRemoteSocket); err == nil {
		migrator = newPeerMigrator(oldDefault, peerPool.Patterns())
	} else {
		slog.Debug("cannot resolve the legacy peer socket path; forward migration disabled", "error", err)
	}
	// borrower is what everything downstream borrows through. It is an
	// interface, so unlike *peer.Pool it is not nil-receiver safe — a nil pool
	// leaves it nil and every use is guarded.
	var borrower peer.Borrower
	if peerPool != nil {
		borrower = peerPool
		if migrator != nil {
			borrower = &migratingBorrower{pool: peerPool, mig: migrator}
		}
	}

	// Peer-socket token borrow. If no local token was usable and a peer socket
	// is configured, try borrowing a live token from the peer before any
	// method-specific flow. This runs for every startup mode (web, headless,
	// interactive) — crucially the headless idle path below, which otherwise
	// only watches the token file and would never dial the socket, leaving a
	// host that can only borrow stuck waiting forever. Best-effort: a
	// missing/stale socket or an unusable token leaves authenticated false and
	// the normal flow continues. The borrowed token is held in memory only
	// (never written to the token file) so the peer stays the single owner.
	if !authenticated && borrower != nil {
		if token, source := borrower.Borrow(ctx); token != "" {
			vc.SetToken(token)
			if _, err := vc.LookupSelf(ctx); err == nil {
				slog.Info("using vault token borrowed from peer socket", "socket", source)
				authenticated = true
			} else {
				slog.Warn("token from peer socket is not usable, proceeding to configured auth flow", "socket", source, "error", err)
				denyList.NoteRejection(ctx, token, err)
				vc.SetToken("")
			}
		}
	}

	// Create sync engine (safe before authentication — no Vault calls until RunLoop).
	statePath := filepath.Join(paths.CacheDir(), "state.json")
	engine := sync.NewEngine(cfg, vc, username, statePath)
	engine.DryRun = flagDryRun

	// Secret-write notices: this daemon publishes its own writes (token
	// rotations, mirrored copies) on GET /api/v1/events, and the relay
	// listens to the peers it borrows from. Together they close the gap
	// between a write and the next sync poll on hosts that have no Vault
	// event stream — Community edition, or any host reached only through a
	// forwarded socket. See internal/events and peer.Relay.
	//
	// The relay runs wherever the pool exists, which with the default
	// token_socket patterns is every daemon, Windows and dotvaultw.exe
	// included: with no peer present it costs one glob every 30s, and a host
	// that does borrow needs no extra configuration to hear its peers.
	//
	// A relayed notice is re-announced on this daemon's own hub, not only
	// acted on: a host that borrows from this one — chained further
	// downstream, or a program using the client facade's Subscribe — hears
	// it the same way it hears this daemon's own writes. One dedup table is
	// shared by the relay and this daemon's own announcements, so a notice
	// that comes back round a mesh of peers is recognised and goes no
	// further.
	eventHub := events.NewHub()
	eventSeen := events.NewSeen()
	if peerPool != nil {
		relay := peer.NewRelay(peerPool, relayedNotice(engine.TriggerSync, eventHub),
			peer.WithFanOut(), peer.WithSeen(eventSeen))
		peerRelay.Store(relay)
		go relay.Run(ctx)
	}

	// Build the SSH agent backend if enabled. Construction is side-effect-free
	// (no Vault calls — vault-ca ephemeral keys are generated in memory), so
	// it is safe before authentication and lets the web server surface agent
	// status.
	var agentSvc *agent.Service
	if cfg.Agent.Enabled {
		agentSvc, err = agent.NewService(cfg.Agent, vc, cfg.Vault.KVMount, cfg.Vault.UserPrefix, username, nil)
		if err != nil {
			return fmt.Errorf("ssh agent: %w", err)
		}
		// Serve the agent now, before authentication, for the same reason the
		// HTTP surfaces start here: a client must get an honest answer while
		// startup is still acquiring a token, not silence. The listener used
		// to wait for the first successful auth, which under systemd socket
		// activation left the already-published endpoint accepted-but-unread
		// — and a daemon with no local token and no peer to borrow from waits
		// in waitForHeadlessToken indefinitely, so ssh clients and `dotvault
		// status` blocked forever rather than for the seconds of a restart.
		// The backend's token probe keeps the pre-auth reply immediate ("no
		// identities", and a refusal on Sign) until a token arrives; the
		// reauth gate is wired below, once the lifecycle manager exists.
		//
		// A later startup failure can now return with the socket bound and no
		// one waiting on Run to unlink it. That is benign: uds.Listen removes
		// a stale socket no live instance owns on the next start, and under
		// systemd activation the node belongs to the socket unit and must not
		// be unlinked anyway.
		go agentSvc.Run(ctx)
		slog.Info("ssh agent enabled", "endpoint", agentSvc.Endpoint(), "endpoints", agentSvc.Endpoints())
	}

	// Start the HTTP surfaces if either is enabled — the loopback web UI
	// (web.enabled) and/or the local API socket (api.enabled). Both are
	// started before authentication: the web UI so it can serve the
	// browser-based login flow, and the socket so a client that borrows from
	// this daemon gets an honest 401 while startup is still acquiring a
	// token, rather than finding no socket at all. That window is not
	// hypothetical — a headless daemon can sit in waitForHeadlessToken
	// indefinitely, and its clients should be able to poll it throughout.
	var webServer *web.Server
	if cfg.Web.Enabled || apiSocket != "" {
		webCfg := web.ServerConfig{
			WebCfg:        cfg.Web,
			VaultCfg:      cfg.Vault,
			SyncCfg:       cfg.Sync,
			ObsCfg:        obsCfgForWeb,
			AgentCfg:      cfg.Agent,
			APICfg:        cfg.API,
			APISocketPath: apiSocket,
			BrowserCfg:    cfg.Browser,
			RemoteCfg:     cfg.RemoteConfig,
			RemoteStatus:  remoteStatus,
			Rules:         cfg.Rules,
			Vault:         vc,
			Engine:        engine,
			Events:        eventHub,
			Username:      username,
			TokenFilePath: tokenPath,
			Version:       version,
			// Lets the login view render the right form for the one-time
			// certificate bootstrap. Empty for every non-mtls method.
			BootstrapMethod: bootstrapMethodForWeb(cfg),
			BootstrapMount:  bootstrapMountForWeb(cfg),
		}
		if agentSvc != nil {
			webCfg.Agent = agentSvc.Backend
		}
		webServer, err = web.NewServer(webCfg)
		if err != nil {
			slog.Error("failed to create web server", "error", err)
		} else {
			// The peer pool exists before any auth, so its status is
			// wired here rather than with the post-auth blocks below:
			// "which sockets am I waiting on, and is one evicted" is
			// precisely the question a headless daemon idling for its
			// first peer token needs answered.
			if peerPool != nil {
				webServer.SetPeerStatus(peerPool.Status)
			}
			go func() {
				if err := webServer.Start(); err != nil {
					slog.Error("web server error", "error", err)
				}
			}()
			defer func() {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer shutdownCancel()
				webServer.Shutdown(shutdownCtx)
			}()

			// Wait for the server to start listening before proceeding.
			// This ensures WaitForAuth cannot block if the server failed to bind.
			if err := webServer.WaitReady(); err != nil {
				return fmt.Errorf("web server failed to start: %w", err)
			}
		}
	}

	// Build the client certificate source once, for both the Docker volume
	// plugin below and the FUSE mount after authentication, so a certificate
	// signed for one is the one the other serves. Safe before auth: it signs
	// lazily and reports clientcert.ErrNoToken until the client holds a
	// token. Never fatal; nil when client_cert is off or cannot be built.
	certSrc := buildClientCertSource(cfg, vc, username)
	if certSrc != nil && webServer != nil {
		webServer.SetClientCertStatus(func() clientcert.Status { return clientcert.StatusOf(certSrc) })
	}

	// Serve the Docker volume plugin, before authentication for the same
	// reason the agent and HTTP listeners start here: the engine's
	// bookkeeping calls (`docker volume ls`, `create`, `inspect`) need no
	// token, and a Mount that would have to populate a volume is refused by
	// the driver with a message naming the cause rather than by an absent
	// socket the engine reports as "plugin not found". Never fatal — see
	// startDockerVolumes.
	dockerDriver := startDockerVolumes(ctx, cfg, dockerSocket, dockerVolumeDir, vc, username, certSrc)
	if dockerDriver != nil && webServer != nil {
		webServer.SetDockerStatus(dockerDriver.Status)
	}

	// Sync the keyless rules before authenticating. A rule with no vault_key
	// reads nothing from Vault — it renders from {{ username }} and literals —
	// so a token buys it nothing, yet until this ran here it waited for one
	// anyway: the initial sync is the first thing past a startup with two
	// indefinite gates in it. Authentication is the obvious one (a headless host
	// with nothing to borrow yet, a borrow-only host whose forward is not up, a
	// web-mode daemon with nobody at the browser), and those are exactly the
	// hosts whose managed ssh_config is wanted *before* the login rather than
	// after it — it is what carries the RemoteForward that creates the socket
	// the token is then borrowed over. The first-run enrolment wizard is the
	// other gate, and it blocks the sync engine even on a host that
	// authenticated fine, which is why this pass is unconditional rather than
	// gated on !authenticated.
	//
	// Placed *after* the agent and HTTP listeners rather than beside the engine
	// construction above, and the order is load-bearing: syncRule is synchronous
	// file I/O observing no deadline, so on a host whose home directory is slow
	// or hung (NFS, autofs, a Windows rename behind an AV scanner) this pass can
	// take arbitrarily long — and ahead of the listeners it would delay the very
	// "answer immediately instead of leaving a client on a connection nobody
	// reads" guarantee those blocks exist to provide, plus the Windows tray.
	// Behind them, a stall costs only the thing that was already going to wait.
	//
	// RunKeyless logs the start and each rule's failure itself, so only the
	// summary is reported here — deliberately without the error text, which
	// would repeat what was already logged per rule, at a level implying a
	// failure the daemon is in fact carrying on past. Never fails startup: per-
	// rule isolation is the engine's invariant, and the same rules run again in
	// the first full cycle, where the state store makes them a no-op unless
	// something changed.
	if ok, failed := engine.RunKeyless(ctx); failed > 0 {
		slog.Warn("some rules that need no vault token could not be synced before authenticating", "synced", ok, "failed", failed)
	}

	// Authenticate if needed.
	if !authenticated {
		if cfg.Vault.BorrowOnly {
			// This host runs no fresh-auth flow of its own, by design (see
			// config.VaultConfig.BorrowOnly): AuthMethod, mtls settings, the
			// web login view, and any interactive TTY prompt are all beside
			// the point here. The only path to a token is borrowing one over
			// borrowSockets, which the inline attempt above already tried
			// once and failed (authenticated is still false) — so idle and
			// keep retrying the borrow exactly as a headless host with no
			// interactive facility does, rather than failing startup. A
			// token dropped into the file manually (an emergency override)
			// is still picked up, since waitForHeadlessToken watches it too.
			slog.Warn("borrow-only mode: this host runs no fresh-auth flow of its own (auth_method, if set, is ignored); idling until a vault token can be borrowed from a peer socket", "sockets", borrowSockets)
			if !waitForHeadlessToken(ctx, vc, headlessTokenPath(cfg.Vault.AuthMethod, tokenPath, cfg.Vault.BorrowOnly), borrower, &peerChanged, denyList) {
				slog.Info("shutting down before a vault token was borrowed")
				return nil
			}
			slog.Info("borrowed vault token from peer socket; continuing startup")
			authenticated = true
		} else if config.IsMTLSMethod(cfg.Vault.AuthMethod) {
			// Certificate auth: the steady state (load credential → cert
			// login) needs no human and works headlessly, so it takes
			// precedence over the web/TTY branching. Only first-run bootstrap
			// needs a human — and when the web UI is enabled that bootstrap
			// runs through the web login view (see below) rather than requiring a
			// browser dotvault can open or a TTY to prompt on.
			mgr := &auth.Manager{
				VaultClient:      vc,
				TokenFilePath:    tokenPath,
				AuthMethod:       cfg.Vault.AuthMethod,
				AuthMount:        cfg.Vault.AuthMount,
				AuthRole:         cfg.Vault.AuthRole,
				OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
				Borrower:         borrower,
				Policy:           vaultPolicyConstraint(cfg),
				Username:         username,
				MTLS:             mtlsParams(cfg, username),
			}
			// Web-driven bootstrap. Only the first-run bootstrap needs a
			// human; wiring the hook costs nothing when a credential already
			// exists, because runBootstrap is never reached in that case.
			// Without it a host with no browser dotvault can open and no TTY
			// could not bootstrap at all even with the web UI up and serving.
			//
			// The hook hands back a RAW, un-downscoped token that the login view
			// login deliberately does not adopt: it carries pki/sign and is
			// consumed immediately to mint the certificate. See
			// web.Server.BootstrapLogin.
			if webServer != nil {
				mgr.BootstrapLogin = func(ctx context.Context) (string, error) {
					// Opening the browser lives inside the hook, not beside
					// it: the hook runs only when a bootstrap is genuinely
					// needed, so the steady-state daemon start (credential
					// present, straight to cert login) never pops a window.
					//
					// Launch is backgrounded so the wait below registers
					// bootstrap mode immediately — the login view polls
					// /api/v1/status for it, and OpenURL can block while it
					// spawns the browser process.
					url := webServer.URL()
					slog.Info("certificate bootstrap required; opening browser for login", "url", url)
					go func() {
						if err := browser.OpenURL(url); err != nil {
							slog.Warn("failed to open browser, please visit URL manually", "url", url, "error", err)
							// Under dotvaultw.exe (GUI subsystem) stderr goes
							// nowhere and the tray is not installed until much
							// later in startup, so the log line above would
							// leave the user with a daemon blocking on a login
							// they cannot reach. A desktop notification is the
							// only channel available at this point; it carries
							// the URL as a clickable action on Windows and in
							// the body elsewhere. Best-effort by design — a
							// notification failure must not fail the bootstrap.
							notifyBootstrapURL(url)
						}
					}()
					return webServer.BootstrapLogin(ctx)
				}
			}
			if err := mgr.Authenticate(ctx); err != nil {
				return fmt.Errorf("authenticate: %w", err)
			}
		} else if webServer != nil && cfg.Web.Enabled {
			// All auth methods go through the web UI when enabled. Gated on
			// cfg.Web.Enabled, not merely on the server existing: a
			// socket-only server has no browsable address and none of the
			// auth routes registered, so routing login through it would block
			// forever waiting for a page nobody can open.
			url := webServer.URL()
			slog.Info("opening browser for authentication", "url", url)
			if err := browser.OpenURL(url); err != nil {
				slog.Warn("failed to open browser, please visit URL manually", "url", url, "error", err)
			}
			if err := webServer.WaitForAuth(ctx); err != nil {
				return fmt.Errorf("web-based authentication: %w", err)
			}
		} else if !isInteractive() {
			// Headless: no web UI to drive auth and no terminal to prompt
			// on. Don't crash and don't spam the logs trying to read from
			// a closed stdin — register a token-file watch and idle until
			// an external interactive facility (e.g. a login profile that
			// runs `dotvault login`) writes a usable token, then fall
			// through into normal startup. The watch is registered
			// synchronously before the first read so a token written
			// during startup cannot be missed.
			slog.Warn("no vault token available and no interactive facility (web UI unavailable, stdin is not a terminal); idling until a token is written to the token file or borrowable from a peer socket")
			if !waitForHeadlessToken(ctx, vc, headlessTokenPath(cfg.Vault.AuthMethod, tokenPath, cfg.Vault.BorrowOnly), borrower, &peerChanged, denyList) {
				// ctx was cancelled (SIGTERM/SIGINT, i.e. a normal service
				// stop) before any usable token arrived. Return nil, not
				// ctx.Err(): rootCmd.Execute maps a non-nil error to
				// exit(1), which would make systemd record a clean stop as
				// a failure. This preserves the pre-change exit-0-on-shutdown
				// behaviour of this branch.
				slog.Info("shutting down before a vault token was written")
				return nil
			}
			slog.Info("picked up vault token written by external facility; continuing startup")
		} else {
			// Traditional auth flow (OIDC with ephemeral listener, LDAP
			// prompt, or token file).
			mgr := &auth.Manager{
				VaultClient:      vc,
				TokenFilePath:    tokenPath,
				AuthMethod:       cfg.Vault.AuthMethod,
				AuthMount:        cfg.Vault.AuthMount,
				AuthRole:         cfg.Vault.AuthRole,
				OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
				Borrower:         borrower,
				Policy:           vaultPolicyConstraint(cfg),
				Username:         username,
				MTLS:             mtlsParams(cfg, username),
			}
			if err := mgr.Authenticate(ctx); err != nil {
				return fmt.Errorf("authenticate: %w", err)
			}
		}
	}

	// Start token lifecycle manager. Wire the token-file path so that on
	// detecting an invalid token the manager can pick up a fresh value
	// written by an external facility (`dotvault login`) before forcing a
	// full re-auth. In web mode register a callback that clears the
	// in-memory token, invalidating any browser session sitting on a
	// stale "logged-in" view.
	//
	// Under a no-persist method the path is deliberately NOT wired, so the
	// manager never reads the file (see auth.PersistTokenAtRest). Removing the
	// file at login would otherwise be undone at runtime: a file appearing
	// afterwards — restored from a backup, written by an older build, or
	// dropped by anything running as this user — would be adopted on the next
	// recovery, and ahead of the certificate hook that is the correct source
	// of a replacement token for this method.
	lm := auth.NewLifecycleManager(vc, 5*time.Minute, cfg.Vault.DisableTokenRenewal)
	if effectivePersistTokenAtRest(cfg) {
		lm.SetTokenFilePath(tokenPath)
	}
	lm.SetBorrower(borrower)
	// Hand over the cache startup has been populating, so a token the reuse
	// check or the headless idle already watched Vault reject is not presented
	// again by the recovery poll.
	lm.SetTokenDenylist(denyList)
	if webServer != nil {
		lm.SetOnReauth(webServer.ForceReauth)
		// Let /api/v1/token decline once this daemon knows its own token is
		// dead, so a borrowing client is not handed a credential that cannot
		// work. Wired here because the lifecycle manager does not exist when
		// the server is constructed.
		webServer.SetReauthGate(lm)
	}
	// Certificate auth recovers without a human: the credential that mints
	// tokens is already on this host, so an expired or revoked token is fixable
	// on the spot. Registering this is what keeps a cert-auth daemon headless
	// in steady state — the startup cert login is otherwise the only one, and
	// ReissueIfDue rotates the certificate rather than the token, so a token
	// that expired mid-session would strand the daemon until a restart.
	// Gated the same way mtlsParams is (IsMTLSMethod AND NOT borrow_only): a
	// borrow-only host must recover only by re-borrowing (which tryReload
	// already does via lm's token sockets), never by a cert login of its
	// own, even when auth_method happens to be a cert method left over from
	// a shared base config — see mtlsParams and config.VaultConfig.BorrowOnly.
	if config.IsMTLSMethod(cfg.Vault.AuthMethod) && !cfg.Vault.BorrowOnly {
		recoverMgr := &auth.Manager{
			VaultClient:   vc,
			TokenFilePath: tokenPath,
			AuthMethod:    cfg.Vault.AuthMethod,
			AuthMount:     cfg.Vault.AuthMount,
			AuthRole:      cfg.Vault.AuthRole,
			Policy:        vaultPolicyConstraint(cfg),
			Username:      username,
			MTLS:          mtlsParams(cfg, username),
			// No BootstrapLogin: recovery must never start a bootstrap. See
			// Manager.CertLoginFromStore.
		}
		lm.SetRecover(recoverMgr.CertLoginFromStore)
	}
	lmPtr.Store(lm)
	lifecycleErrCh := lm.Start(ctx)

	// For the cert auth methods, run a periodic re-issuance check. The
	// lifecycle manager renews the *token*, but a Vault PKI *certificate*
	// cannot be renewed — it must be re-minted before expiry. Without this, a
	// long-running daemon whose token keeps renewing never re-enters the cert
	// flow, and the certificate could sail through its reissue_before window
	// and expire. The check is cheap (a file stat + window comparison) and
	// only mints when due, using the current operational token.
	if mtlsP := mtlsParams(cfg, username); mtlsP != nil {
		reissueMgr := &auth.Manager{
			VaultClient:      vc,
			TokenFilePath:    tokenPath,
			AuthMethod:       cfg.Vault.AuthMethod,
			AuthMount:        cfg.Vault.AuthMount,
			AuthRole:         cfg.Vault.AuthRole,
			OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
			Borrower:         borrower,
			Policy:           vaultPolicyConstraint(cfg),
			Username:         username,
			MTLS:             mtlsP,
		}
		go func() {
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := reissueMgr.ReissueIfDue(ctx); err != nil {
						slog.Warn("mtls certificate re-issuance check failed", "error", err)
					}
				}
			}
		}()
	}

	// Wire the SSH agent's re-auth gate now that the lifecycle manager exists,
	// so a Sign issued during a later token refresh blocks briefly on it
	// instead of failing. The listener is already serving (started before
	// authentication, above); SetReauthGate is atomic precisely so it can be
	// wired under a live listener.
	//
	// SetReauthReporter is the write side of the same relationship: a source
	// error (the vault-ca source's certificate mint hitting a 403, most
	// often) is reported back to lm so recovery starts immediately instead of
	// waiting out lm's own checkInterval — see LifecycleManager.NotifyRejected.
	if agentSvc != nil {
		agentSvc.Backend.SetReauthGate(lm)
		agentSvc.Backend.SetReauthReporter(lm)
	}

	// The client certificate source takes the same two seams, for the same
	// reasons: a sign that would start mid-replacement waits for it rather
	// than presenting the token Vault just rejected, and a pki/sign (or the
	// common-name lookup-self) refused with a 403 starts recovery now. Built
	// before authentication like the agent's backend, so wired here.
	wireClientCertLifecycle(certSrc, lm)

	// Mount the filesystem now that we hold a Vault token: every read it
	// serves is a Vault call, so a mount that came up first would answer
	// errors to anything that happened to look at the directory. The agent
	// listener deliberately does not wait this way (it is already serving);
	// the difference is that an agent has an honest empty answer and a
	// filesystem has none. Never fatal — see startFUSE.
	if fuseSvc := startFUSE(ctx, cfg, vc, username, certSrc); fuseSvc != nil && webServer != nil {
		webServer.SetFUSEStatus(fuseSvc.Status)
	}

	// Build and start the managed-SSH-forward subsystem now that we hold a
	// Vault token: its SSH identity (the agent backend's Signers) may need
	// to mint a Vault-CA certificate or read a KV-stored key, either of
	// which requires an authenticated Vault client. Deferred to this point
	// rather than constructed alongside agentSvc above so a remote's first
	// connection attempt never races startup and lands in the 5-minute
	// auth-failure backoff floor over what would otherwise resolve within
	// seconds. Neither precondition (agent.enabled, a local API surface) is
	// fatal — see startSSHForwards.
	var sshBackend sshfwd.SignerSource
	if agentSvc != nil {
		sshBackend = agentSvc.Backend
	}
	sshManager, sshRegistry, _ := startSSHForwards(ctx, cfg, sshBackend, username)
	if sshManager != nil {
		defer sshManager.Close()
		if webServer != nil {
			webServer.SetSSHRegistry(sshRegistry, sshManager.Status)
		}
	}

	// Watch the token file for replacement and nudge the lifecycle
	// manager to re-read it immediately. This is the in-process
	// analogue of the old systemd `.path` unit (which SIGHUP'd the
	// daemon on every token-file change) and is complementary to
	// the still-present SIGHUP handler. On Linux it uses inotify on the
	// token file's parent directory; on other platforms it is a no-op
	// that blocks until shutdown. Creation and update events trigger a
	// reload; deletes are ignored so the daemon keeps using its current
	// token until a new one is written.
	//
	// Skipped entirely under a no-persist method: there is no file to watch,
	// and waking the manager on one appearing is precisely the behaviour the
	// unwired path above exists to prevent.
	onTokenChange := func() {
		slog.Debug("vault token file changed, re-reading")
		lm.Reload()
	}
	if !effectivePersistTokenAtRest(cfg) {
		slog.Debug("token-file watcher not started; this auth method keeps no token at rest", "auth_method", cfg.Vault.AuthMethod)
	} else if tw, err := tokenwatch.New(tokenPath, onTokenChange); err != nil {
		slog.Warn("token-file watcher unavailable; relying on periodic re-read", "error", err)
	} else {
		onTokenChange() // reconcile a token that appeared during startup
		go func() {
			defer tw.Close()
			if err := tw.Run(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("token-file watcher stopped", "error", err)
			}
		}()
	}

	// Now that lm exists, publish it as the pool watcher's destination. An SSH
	// RemoteForward that reconnects re-creates its socket; if the daemon's
	// borrowed token expired while the socket was stale (so the lifecycle
	// manager is already in its needs-reauth recovery state), this picks up a
	// fresh peer token the moment the socket comes back rather than waiting out
	// the 10s recovery poll. lm.Reload triggers tryReload, which already
	// consults the pool after the file/env candidates.
	//
	// The gate is ReauthSignalled, not NeedsReauth: the question here is "does
	// the daemon need someone to find it a token", which is the signal.
	// NeedsReauth is the broader gate and is also true while a reload is
	// already in flight — nudging there would queue a second reload that
	// adopts any *different* valid candidate, which is exactly the demotion
	// of a healthy token this check exists to prevent (an unconditional nudge
	// would do the same every time the forwarder flapped).
	//
	// The watcher itself is Linux-only (inotify) and a no-op elsewhere, where
	// the recovery poll already re-borrows within 10s; the pool watches each
	// pattern's parent directory because a reconnecting forwarder replaces the
	// inode.
	reborrow := func() {
		if !lm.ReauthSignalled() {
			// Current token is healthy; don't demote it to a borrowed one.
			return
		}
		slog.Debug("peer socket changed and re-auth is pending, re-borrowing")
		lm.Reload()
	}
	peerChanged.Store(&reborrow)

	// Start refresh manager for any enrolment whose engine rotates its own
	// credentials (JFrog, Databricks, GitHub expiring tokens). Failures are
	// logged and retried on the next tick — never fatal to the daemon.
	//
	// Every version change re-syncs files at once instead of at the next
	// poll: GitHub, for one, invalidates the previous access token the
	// moment it issues a new one, so the token on disk stops working the
	// instant a rotation lands in Vault. This host's own writes are also
	// published for peers borrowing from it; a change it merely observed
	// was written, and announced, by someone else.
	onSecretChange := secretChangeHook(engine.TriggerSync, eventHub, eventSeen)
	rm := enrol.NewRefreshManager(
		vc,
		cfg.Vault.KVMount,
		cfg.Vault.UserPrefix+username+"/",
		cfg.Enrolments,
		5*time.Minute,
		enrol.WithChangeHook(onSecretChange("refresh")),
	)
	rm.Start(ctx)

	// Start watch manager for enrolments that mirror an upstream Vault
	// secret (currently the copy engine). Polls at the sync interval and,
	// where Vault Enterprise events are available, reacts to source-write
	// events within seconds. Distinct from RefreshManager because the two
	// concerns (token rotation vs. data mirroring) are orthogonal.
	wm := enrol.NewWatchManager(
		vc,
		cfg.Vault.KVMount,
		cfg.Vault.UserPrefix+username+"/",
		username,
		cfg.Enrolments,
		cfg.Sync.Interval,
		enrol.WithWatchChangeHook(onSecretChange("watch")),
	)
	wm.Start(ctx)
	go func() {
		const reauthCooldown = 10 * time.Minute
		var lastReauthOpen time.Time

		for err := range lifecycleErrCh {
			slog.Warn("token lifecycle error, re-authentication may be needed", "error", err)
			// cfg.Web.Enabled, not merely webServer != nil: a socket-only
			// server has no browsable address, so re-opening a browser would
			// mean handing the opener an empty URL.
			if webServer != nil && cfg.Web.Enabled {
				if lastReauthOpen.IsZero() || time.Since(lastReauthOpen) >= reauthCooldown {
					lastReauthOpen = time.Now()
					url := webServer.URL()
					slog.Info("opening browser for re-authentication", "url", url)
					if err := browser.OpenURL(url); err != nil {
						slog.Warn("failed to open browser for re-auth", "url", url, "error", err)
					}
				}
			}
		}
	}()

	// enrolMgr drives the terminal wizard and exists only in CLI-interactive
	// mode; the refresh loop below treats it as optional.
	var enrolMgr *enrol.Manager
	if webServer != nil && cfg.Web.Enabled {
		// Web mode: let the browser drive enrolments. Gated on the browser
		// surface actually existing — a socket-only daemon registers no
		// enrolment routes and no browser can reach a Unix socket, so waiting
		// for the browser to complete an enrolment would block until ctx.
		//
		// WaitForEnrolments returns immediately unless the first-run wizard is
		// actually warranted (nothing enrolled yet); an outstanding enrolment
		// on a host that already has credentials is addressed from the main
		// site and must not hold up the sync engine. See NeedsWizard.
		webServer.InitEnrolments(ctx, cfg.Enrolments)

		waitDone := make(chan struct{})
		go func() {
			webServer.WaitForEnrolments()
			close(waitDone)
		}()

		select {
		case <-waitDone:
		case <-ctx.Done():
			slog.Info("stopping enrolment wait due to shutdown")
		}
	} else if !isInteractive() {
		// Headless CLI mode: no web UI, no terminal. Skip the enrolment
		// wizard entirely — engines that prompt would either fail or hang
		// without a TTY. The RefreshManager started above continues to
		// rotate already-enrolled credentials, and the config-refresh loop
		// below still propagates rule/enrolment changes to the sync engine
		// and refresh/watch managers; only the interactive wizard is
		// unavailable in this mode.
		if len(cfg.Enrolments) > 0 {
			slog.Info("skipping enrolment wizard: stdin is not a terminal and web UI is not running")
		}
	} else {
		// CLI mode: terminal-based wizard.
		enrolIO := enrol.IO{
			Out:      os.Stderr,
			Browser:  browser.OpenURL,
			Log:      slog.Default(),
			Username: username,
			PromptSecret: func(label string) (string, error) {
				fd := int(os.Stdin.Fd())
				if !term.IsTerminal(fd) {
					return "", fmt.Errorf("cannot prompt for passphrase: stdin is not a terminal (use web UI or set passphrase to unsafe)")
				}
				fmt.Fprintf(os.Stderr, "%s ", label)
				pass, err := term.ReadPassword(fd)
				fmt.Fprintln(os.Stderr) // newline after hidden input
				if err != nil {
					return "", err
				}
				return string(pass), nil
			},
		}
		enrolMgr = enrol.NewManager(enrol.ManagerConfig{
			Enrolments: cfg.Enrolments,
			KVMount:    cfg.Vault.KVMount,
			UserPrefix: cfg.Vault.UserPrefix + username + "/",
		}, vc, enrolIO)
		if _, err := enrolMgr.CheckAll(ctx); err != nil {
			slog.Warn("enrolment check failed", "error", err)
		}
	}

	// Config refresh loop — runs in every daemon mode (web, headless, CLI).
	// Reuses the loadCfg closure captured at startup so each tick tracks the
	// exact source the daemon first loaded (same resolved system path, same
	// --config override, bypass policy decided once) and re-runs the remote
	// overlay's conditional GET, then fans dynamic-section changes out to the
	// running subsystems.
	refreshInterval := cfg.Sync.Interval
	if cfg.RemoteConfig.RefreshInterval > 0 {
		refreshInterval = cfg.RemoteConfig.RefreshInterval
	}
	go runConfigRefresh(ctx, refreshDeps{
		load:           loadCfg,
		interval:       refreshInterval,
		initial:        cfg,
		initialStatic:  initialStatic,
		reload:         configReloadCh,
		engine:         engine,
		refreshManager: rm,
		watchManager:   wm,
		web:            webServer,
		enrolManager:   enrolMgr,
		sshRegistry:    sshRegistry,
	})

	slog.Info("starting dotvault daemon", "version", version, "user", username)

	// The sync engine drives the initial RunOnce internally; the
	// AfterInitialSync hook below fires the daemon's readiness
	// signals (web-server /readyz gate, sd_notify(READY=1))
	// exactly once, synchronously, between the initial cycle and
	// the long-running loop. Partial first-cycle failures still
	// count as "ready": the daemon has made its best attempt and
	// future cycles will retry; we don't want a single transient
	// error to wedge readiness forever.
	afterInitial := func() {
		// The engine already gates on ctx.Err() before calling
		// the hook, but a future refactor that invokes it via
		// another path could bypass that guard. Re-check here so
		// we never sequence READY=1 → STOPPING=1 in the same
		// systemd start-up window — that confuses unit-state
		// accounting and any After=dotvault.service ordering.
		if ctx.Err() != nil {
			return
		}
		if webServer != nil {
			webServer.MarkInitialSyncComplete()
		}
		// sd_notify(READY=1) is sent here, after auth and the
		// initial sync, so anything depending on dotvault.service
		// blocks until secrets are actually on disk. The
		// watchdog ticker was started earlier (right after ctx)
		// so a long startup doesn't miss the watchdog window.
		// Both calls are no-ops on non-Linux and when
		// NOTIFY_SOCKET is unset; a non-nil return from Ready()
		// means a genuine socket write failure (warn loudly so
		// the systemd "start-limit-hit" log has a breadcrumb).
		if err := sdNotify(daemon.SdNotifyReady); err != nil {
			slog.Warn("sd_notify READY=1 failed; systemd unit may time out", "error", err)
		}
	}

	// Run the sync engine on a goroutine and the tray (Windows) or a
	// blocking ctx-wait (everything else) on the main goroutine. The tray
	// must own the main goroutine because the Win32 message pump requires
	// runtime.LockOSThread on the same OS thread that creates the window.
	// If the sync loop exits unexpectedly we cancel the context to wake
	// tray.Run up and let the daemon shut down cleanly.
	loopErrCh := make(chan error, 1)
	go func() {
		loopErrCh <- engine.RunLoop(ctx, sync.AfterInitialSync(afterInitial))
		cancel()
	}()

	trayCfg := tray.Config{
		Tooltip: fmt.Sprintf("dotvault %s", version),
		OnExit: func() {
			slog.Info("exit requested from tray")
			cancel()
		},
		// Windows never delivers SIGHUP, so the tray menu is dotvaultw's
		// (and the console daemon's) reload trigger. Same body as the
		// SIGHUP handler: token-file re-read plus an immediate
		// config-refresh pass.
		OnReload: func() {
			slog.Info("config reload requested from tray, re-reading vault token file and reloading configuration")
			reloadNow()
		},
	}
	if webServer != nil {
		// Empty for a socket-only daemon; the tray omits its "View web UI"
		// entry rather than opening nothing.
		trayCfg.WebURL = webServer.URL()
	}
	if err := tray.Run(ctx, trayCfg); err != nil {
		// A failed tray (e.g. RegisterClassEx, CreateWindow, or
		// Shell_NotifyIcon refused on a session that has no shell) must
		// not take the daemon down with it. Log and fall back to a plain
		// ctx wait so the sync engine keeps running headlessly until
		// signal/lifecycle cancels it.
		slog.Warn("tray exited with error; daemon continues running headlessly", "error", err)
		if ctx.Err() == nil {
			<-ctx.Done()
		}
	}

	// Tray returned because the user picked Exit or ctx was cancelled
	// elsewhere (signal handler, lifecycle manager, headless fallback).
	// Stop the sync loop and propagate its result. Notify systemd we're
	// stopping so the unit state reflects the shutdown sequence rather
	// than appearing to crash.
	_ = sdNotify(daemon.SdNotifyStopping)
	cancel()
	return <-loopErrCh
}

func runSync(cmd *cobra.Command, args []string) error {
	setupLogging()

	cfg, cfgPath, err := loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx := context.Background()

	// Cron-style one-shot invocations still need to push their metrics
	// out before exit. The deferred Shutdown invokes ForceFlush
	// internally, so the last batch makes it out before the process
	// exits.
	obsProvider := initObservability(ctx, cfg.Observability)
	defer shutdownObservability(obsProvider)
	// Zero out the bearer-token map post-Init for the same
	// reason as the daemon path — keep credentials out of the
	// heap-resident Config struct.
	cfg.Observability.Headers = nil
	cfg.Observability.Metrics.Headers = nil
	cfg.Observability.Logs.Headers = nil

	// Same rationale as runDaemon — emit the GPO-managed notification
	// after the LoggerProvider is wired up. See emitConfigSourceLog.
	emitConfigSourceLog(ctx, cfg, cfgPath)

	username, vc, err := authenticate(ctx, cfg)
	if err != nil {
		return err
	}

	statePath := filepath.Join(paths.CacheDir(), "state.json")
	engine := sync.NewEngine(cfg, vc, username, statePath)
	engine.DryRun = flagDryRun

	slog.Info("running single sync cycle", "user", username)
	return engine.RunOnce(ctx)
}

// reportCertCredential prints what can be known about a certificate-auth host
// that keeps no token at rest, without contacting Vault or minting anything.
//
// The certificate envelope IS the credential under mtls+os, so its presence and
// validity window are the meaningful status — more so than a token, which is
// transient and re-derived on demand.
func reportCertCredential(cfg *config.Config) {
	fmt.Printf("Auth: certificate auth (%s) — no token is cached at rest by design\n", cfg.Vault.AuthMethod)
	dir := mtlsStorageDir(cfg)
	info, err := auth.InspectCertCredential(dir)
	switch {
	case err != nil:
		fmt.Printf("  certificate: envelope in %s is unreadable (%v)\n", dir, err)
		return
	case !info.Present:
		fmt.Printf("  certificate: none enrolled in %s (a bootstrap is required)\n", dir)
		return
	}
	state := "valid"
	if info.Expired {
		// Worth calling out rather than just printing a past date: re-issuance
		// needs a still-valid certificate, so this state is not self-healing.
		state = "EXPIRED — no token can be derived; re-enrolment required"
	}
	fmt.Printf("  certificate: %s (identity %s, backend %s, not_after %s)\n",
		state, info.Identity, info.Backend, info.NotAfter.Format(time.RFC3339))
	if !info.Expired {
		fmt.Println("  the daemon re-derives an operational token from this certificate as needed")
	}
}

// printPeerPoolStatus renders the borrow chain for `dotvault status`, one tier
// at a time and in borrow order.
//
// Both the patterns and the resolved members are printed, because they answer
// different questions: the pattern says what was configured, while a member
// says which socket actually exists right now — and it is the member list that
// distinguishes "two workstations forwarded, one of them evicted" from "nowhere
// to borrow from", which a pattern-only view collapsed into one unhelpful line.
// Evicted members are shown deliberately: eviction is a re-probe window, not a
// verdict, so a socket in that state is still part of the picture.
// labels names each tier (newBorrowChain supplies them in Status order); a
// tier with no label falls back to the generic wording rather than going
// unnamed, since the labels are cosmetic and must not gate the diagnostics.
func printPeerPoolStatus(labels []string, tiers []peer.Status) {
	for i, st := range tiers {
		label := "token socket pattern"
		if i < len(labels) {
			label = labels[i]
		}
		for _, p := range st.Patterns {
			fmt.Printf("  %s: %s\n", label, p)
		}
		if len(st.Members) == 0 {
			fmt.Println("    none present")
			continue
		}
		for _, m := range st.Members {
			state := "active"
			if m.Evicted && m.EvictedAt != nil {
				state = "evicted " + m.EvictedAt.Format("15:04:05")
			} else if m.Evicted {
				state = "evicted"
			}
			fmt.Printf("    %s (%s, last seen %s)\n", m.Path, state, m.LastSeen.Format("2006-01-02 15:04:05"))
		}
	}
}

func runStatus(cmd *cobra.Command, args []string) error {
	setupLogging()

	cfg, _, remoteStatus, err := loadConfigRemote()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx := context.Background()

	// Try to connect to Vault
	vc, err := vault.NewClient(vault.Config{
		Address:       cfg.Vault.Address,
		CACert:        cfg.Vault.CACert,
		TLSSkipVerify: cfg.Vault.TLSSkipVerify,
	})
	if err != nil {
		fmt.Printf("Vault connection: ERROR (%v)\n", err)
		return nil
	}

	// Resolve a token the same way the daemon does at startup: the local
	// candidates first (DOTVAULT_TOKEN env, then ~/.dotvault-token), and if
	// neither is present, borrow one from a configured peer socket. Without
	// the socket fallback, a headless box that is authenticated purely by
	// borrowing from a peer (no token file at rest) reports "not
	// authenticated" here even though the running daemon is happily serving
	// secrets — see vault.token_socket in CLAUDE.md.
	//
	// Under mtls+os there is deliberately no token at rest, so the file is not
	// a source here — and its absence says nothing about whether the host is
	// working. Report on the credential that actually exists instead: the
	// certificate. That is verifiable from disk, side-effect free, and closer to
	// what the operator wants to know. This carve-out does not apply under
	// vault.borrow_only, even when auth_method happens to be the literal
	// "mtls+os": auth_method is ignored entirely in that mode, so there is no
	// certificate to report on, and persistsToken (effectivePersistTokenAtRest)
	// folds that in so the token-file/borrow-only paths below apply instead.
	//
	// The alternative — performing a certificate login so status could show a
	// live token — was rejected: `status` is an informational command, and
	// minting a Vault token (with its lease) merely to answer "am I set up?"
	// makes an observation command a mutating one.
	persistsToken := effectivePersistTokenAtRest(cfg)
	token := resolveTokenForMethod(paths.VaultTokenPath(), persistsToken)
	borrowSockets := cfg.TokenBorrowSockets()
	borrowChain, borrowTiers := newBorrowChain(cfg)
	borrowedFrom := ""
	if token == "" {
		if peerToken, source := borrowChain.Borrow(ctx); peerToken != "" {
			token = peerToken
			borrowedFrom = source
		}
	}
	switch {
	case token == "" && !persistsToken:
		// mtls+os keeps no token at rest, so "no token" is the designed state,
		// not a fault. Report the certificate — the credential that actually
		// persists — INSTEAD of the token verdict below, which would otherwise
		// print a contradictory "not authenticated" line beneath it.
		reportCertCredential(cfg)
	case token == "" && len(borrowSockets) > 0:
		fmt.Println("Auth: not authenticated (no local token; no peer socket holds a token)")
		printPeerPoolStatus(borrowTiers, borrowChain.Status())
		if cfg.Vault.BorrowOnly {
			fmt.Println("  (borrow-only mode: this host runs no fresh-auth flow of its own and will keep retrying the borrow)")
		}
	case token == "":
		fmt.Println("Auth: not authenticated (no token)")
	default:
		vc.SetToken(token)
		secret, err := vc.LookupSelf(ctx)
		if err != nil {
			fmt.Printf("Auth: token invalid (%v)\n", err)
		} else {
			ttl := secret.Data["ttl"]
			fmt.Printf("Auth: authenticated (TTL: %v)\n", ttl)
			if borrowedFrom != "" {
				fmt.Printf("  source: borrowed from peer socket (%s)\n", borrowedFrom)
				fmt.Println("  (no token file at rest — the peer is the sole owner; re-borrowed on each login/refresh)")
				printPeerPoolStatus(borrowTiers, borrowChain.Status())
			}
		}
	}

	// Report the local API socket, if configured: whether this host serves
	// the borrow endpoint is the first thing to check when a client on it
	// cannot get a token.
	if cfg.API.Enabled {
		if path, err := cfg.APISocketPath(); err != nil {
			fmt.Printf("\nLocal API socket: enabled (path unresolved: %v)\n", err)
		} else if _, statErr := os.Stat(path); statErr != nil {
			fmt.Printf("\nLocal API socket: enabled but not present at %s (daemon not running?)\n", path)
		} else {
			fmt.Printf("\nLocal API socket: %s\n", path)
		}
	}

	// Show sync state
	statePath := filepath.Join(paths.CacheDir(), "state.json")
	store := sync.NewStateStore(statePath)
	store.Load()

	fmt.Println("\nSync Rules:")
	for _, rule := range cfg.Rules {
		rs := store.Get(rule.Name)
		if rs.VaultVersion == 0 {
			fmt.Printf("  %-20s never synced\n", rule.Name)
		} else {
			fmt.Printf("  %-20s v%d synced %s\n", rule.Name, rs.VaultVersion, rs.LastSynced.Format("2006-01-02 15:04:05"))
		}
	}

	printRemoteConfigStatus(remoteStatus)

	printAgentStatus(ctx, cfg)

	printFUSEStatus(cfg)

	printDockerStatus(ctx, cfg)

	printClientCertStatus(cfg)

	return nil
}

// printRemoteConfigStatus renders the remote-config section of `dotvault
// status`. Only relevant when a remote URL is configured: the status func
// returns nil otherwise and nothing is printed.
func printRemoteConfigStatus(remoteStatus func() *remoteconfig.Status) {
	if remoteStatus == nil {
		return
	}
	rs := remoteStatus()
	if rs == nil {
		return
	}
	fmt.Println("\nRemote Config:")
	fmt.Printf("  url:    %s\n", rs.URL)
	fmt.Printf("  source: %s\n", rs.Source)
	if rs.ETag != "" {
		fmt.Printf("  etag:   %s\n", rs.ETag)
	}
	if !rs.LastSuccess.IsZero() {
		fmt.Printf("  last success: %s\n", rs.LastSuccess.Format("2006-01-02 15:04:05"))
	}
	if !rs.CachedAt.IsZero() {
		fmt.Printf("  cached at:    %s\n", rs.CachedAt.Format("2006-01-02 15:04:05"))
	}
	if rs.LastError != "" {
		fmt.Printf("  last error:   %s\n", rs.LastError)
	}
}

// printAgentStatus renders the SSH agent section of `dotvault status`. The
// agent is only relevant when configured: if `agent.enabled` is false there is
// nothing to show and we never touch the endpoint. When enabled, status acts as
// an agent *client* — it dials the running daemon's socket / pipe and lists the
// identities being served (the `ssh-add -l` equivalent), so the output reflects
// what the daemon actually offers, including a minted certificate's true
// remaining validity. status never creates the endpoint, so a failure to reach
// it is unexpected (the daemon isn't running) and is reported as such — while a
// daemon that answered and simply could not resolve any identity is reported as
// its own case, since the two send an operator looking in completely different
// places. The query is bounded end to end, not just at the dial — see
// agent.QueryListening for why the dial is the half that cannot hang.
func printAgentStatus(ctx context.Context, cfg *config.Config) {
	if !cfg.Agent.Enabled {
		return
	}
	endpoint := agent.ResolveEndpoint(cfg.Agent)
	fmt.Println("\nSSH Agent:")
	fmt.Printf("  endpoint: %s\n", endpoint)

	ids, err := agent.QueryListening(ctx, endpoint)
	if errors.Is(err, agent.ErrListIdentities) {
		// The endpoint answered, so the daemon is running and serving. Only
		// identity resolution failed — usually a Vault-CA source that could
		// not mint for a moment, often while the daemon replaces its own Vault
		// token. Pointing the operator at a missing daemon here would send
		// them after the wrong thing entirely.
		fmt.Printf("  serving, but no identities could be resolved: %v\n", err)
		fmt.Println("  (check the per-source errors on the web dashboard, or retry — a source may be mid-recovery)")
		return
	}
	if err != nil {
		fmt.Printf("  unreachable: %v\n", err)
		fmt.Println("  (agent is enabled but the daemon is not serving this endpoint — is `dotvault run` active?)")
		return
	}
	if len(ids) == 0 {
		// The daemon serves the agent before it authenticates, so an empty
		// list is the normal pre-auth answer as well as the "no keys in Vault"
		// one. Naming both spares the reader guessing which they are looking
		// at; the Auth line above says which it is.
		fmt.Println("  (no identities loaded — the daemon holds no Vault token yet, or no configured key source resolved one)")
		return
	}
	for _, id := range ids {
		line := "  " + id.Fingerprint
		if id.Comment != "" {
			line += " " + id.Comment
		}
		if id.IsCert {
			if id.ExpiresAt != "" {
				line += fmt.Sprintf(" (cert, expires %s)", id.ExpiresAt)
			} else {
				line += " (cert)"
			}
		}
		fmt.Println(line)
	}
}

// runLogin implements `dotvault login` — always forces a fresh login via
// the configured method, ignoring any cached token. This mirrors
// `vault login -address <vault.address> -method <vault.auth_method>` but
// is driven from dotvault's loaded configuration (YAML or GPO) so the
// user doesn't have to re-specify the same parameters on the CLI.
func runLogin(cmd *cobra.Command, args []string) error {
	setupLogging()

	// Local-only: login consumes just the vault section (always local) and
	// must not pay for a remote fetch.
	cfg, _, err := loadConfigLocalOnly()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// dotvault login exists to force a fresh interactive auth flow,
	// ignoring any cached token — and under borrow-only there is no such
	// flow, ever, regardless of whether a peer happens to hold a
	// borrowable token right now. Letting mgr.Login below try the borrow
	// anyway would make this command succeed without persisting anything
	// (a borrowed token is deliberately held in memory only), which
	// contradicts both its own "force a fresh login" contract and the
	// "refused outright" semantics vault.borrow_only documents. Refuse
	// unconditionally instead, before ever touching Vault — mirrors
	// client.Client.Login's identical borrow-only refusal.
	//
	// Deliberately NOT wrapping auth.ErrBorrowOnly: that sentinel means "a
	// borrow was attempted and failed" (see its doc), which is not what
	// happened here — no borrow is ever attempted on this path. Reusing it
	// would make errors.Is(err, auth.ErrBorrowOnly) claim a failed attempt
	// that never occurred; a plain error avoids that false signal.
	if cfg.Vault.BorrowOnly {
		return fmt.Errorf("login: this host is configured with vault.borrow_only: true — it runs no fresh-auth flow of its own, so there is nothing for `dotvault login` to force; `dotvault run` retries the borrow from vault.token_socket %v automatically, and `dotvault status` reports whether a token is currently borrowable", cfg.PeerActionSockets())
	}

	username, err := paths.Username()
	if err != nil {
		return fmt.Errorf("resolve username: %w", err)
	}

	vc, err := vault.NewClient(vault.Config{
		Address:       cfg.Vault.Address,
		CACert:        cfg.Vault.CACert,
		TLSSkipVerify: cfg.Vault.TLSSkipVerify,
	})
	if err != nil {
		return fmt.Errorf("create vault client: %w", err)
	}

	mgr := &auth.Manager{
		VaultClient:      vc,
		TokenFilePath:    paths.VaultTokenPath(),
		AuthMethod:       cfg.Vault.AuthMethod,
		AuthMount:        cfg.Vault.AuthMount,
		AuthRole:         cfg.Vault.AuthRole,
		OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
		Borrower:         newPeerPool(freshLoginBorrowSockets(cfg)),
		Policy:           vaultPolicyConstraint(cfg),
		Username:         username,
		MTLS:             mtlsParams(cfg, username),
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := mgr.Login(ctx); err != nil {
		// Ctrl-C should exit quietly — the user knows they cancelled.
		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("login: %w", err)
	}
	return nil
}

// newLoginCheckCmd defines the `login-check` subcommand. The body of
// the work lives in runLoginCheck; this builder exists so the command
// can carry its own --quiet flag without polluting the top-level flag
// namespace shared by every other subcommand.
func newLoginCheckCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "login-check",
		Short: "Validate cached token on interactive login, renew or re-login as needed",
		Long: `Intended to be wired into shell rc / login-profile scripts via a thin
wrapper that gates on interactivity, TTY, and daemon state. This binary
trusts those preconditions and does not re-check them.

Behaviour:
  - A suppression marker at
    ${XDG_STATE_HOME:-$HOME/.local/state}/dotvault/login-check-suppress
    (overridable with DOTVAULT_SUPPRESS_MARKER) is checked first. If
    the marker's mtime is within DOTVAULT_SUPPRESS_HOURS (default 6),
    the command exits silently. A future mtime is treated as stale so
    clock skew or backup restores cannot lock suppression on.
  - With --no-passwd, exit 0 immediately when the current user has an
    entry in /etc/passwd. In fleets where human accounts come from a
    directory service, a passwd entry means a local machine account
    with no Vault credentials to check — a fleet-wide profile.d script
    can pass this flag unconditionally and stay silent for local
    accounts. The file is parsed directly (getent would merge all NSS
    sources and hide the distinction). Ignored with a warning on
    Windows; a read failure warns and continues with the normal check.
  - Otherwise: if the cached token is valid and still within the first
    half of its creation TTL, exit clean. Past halfway, attempt
    renewal; if renewal fails but the token is still valid, warn with
    the absolute expiry time. If no valid token, print a short
    explanation of why an authentication prompt is about to appear
    (yellow on a colour-capable TTY, plain text otherwise) and then
    run the configured fresh-auth flow. Pass --quiet to suppress that
    explanation when the caller has its own context display.
  - On every exit past the suppression check the marker is refreshed,
    so a declined login, a failed login, an internal error, or Ctrl+C
    all silence the next shell in the window. Ctrl+C exits immediately
    without requiring an additional Enter.

Exits 0 on suppressed, success, decline, cancellation, or expected
authentication failure. Exits 1 on invalid DOTVAULT_SUPPRESS_HOURS or
genuine internal errors.`,
		RunE: runLoginCheck,
	}
	cmd.Flags().Bool("quiet", false, "suppress the explanation printed before triggering an interactive login")
	cmd.Flags().Bool("no-passwd", false, "exit immediately when the current user has a local /etc/passwd entry (ignored on Windows)")
	return cmd
}

// runLoginCheck implements `dotvault login-check`, intended to be wired
// into shell rc / login-profile scripts via a thin wrapper that handles
// environment gating (interactive shell, TTYs, daemon active). The
// binary trusts those preconditions and never re-checks them — see the
// loginsuppress package and the login-check Long help for the full
// contract.
func runLoginCheck(cmd *cobra.Command, args []string) error {
	quiet, _ := cmd.Flags().GetBool("quiet")
	noPasswd, _ := cmd.Flags().GetBool("no-passwd")

	// Catch SIGINT before any other work so a Ctrl+C arriving during
	// setup (env parse, marker stat, term.GetState) cannot fall through
	// to Go's default handler and bypass the terminal-restore +
	// marker-refresh contract. The handler goroutine is started later,
	// once it has marker path / saved terminal state to act on; signals
	// arriving before then sit in the buffered channel and are picked
	// up the moment the goroutine starts. We register only SIGINT
	// because the contract is exclusively about user-initiated
	// cancellation — SIGTERM from a session/process manager should
	// follow Go's default (terminate with non-zero status) rather than
	// silently extending suppression as if the check succeeded.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	defer signal.Stop(sigCh)

	window, err := loginsuppress.Window()
	if err != nil {
		// Invalid DOTVAULT_SUPPRESS_HOURS: surface the problem loudly so
		// the user fixes it. Bypass cobra's error printing so the message
		// reads exactly as specified, and skip marker refresh — leaving
		// the marker untouched means the next shell will also raise the
		// error rather than masking it.
		fmt.Fprintln(os.Stderr, "dotvault: "+err.Error())
		os.Exit(1)
	}

	markerPath := loginsuppress.Path()
	if loginsuppress.IsFresh(markerPath, window, time.Now()) {
		// Suppressed: another invocation within the window already
		// handled (or attempted) the check. Exit silently without
		// touching the marker — refreshing here would extend
		// suppression indefinitely under tight shell-fanout loops.
		// setupLogging() is deliberately deferred until past this point
		// so the suppressed fast path performs zero side effects (no
		// slog handler swap, no future startup-line leakage into shell
		// scrollback).
		return nil
	}

	setupLogging()

	// From here on every exit path refreshes the marker so the next
	// shell startup is silent. The signal handler below explicitly
	// refreshes too (defers do not run after os.Exit).
	defer func() {
		if rerr := loginsuppress.Refresh(markerPath); rerr != nil {
			slog.Warn("failed to refresh login-check suppression marker", "error", rerr, "path", markerPath)
		}
	}()

	// --no-passwd: a user with a local passwd entry is a machine
	// account in a directory-service fleet — nothing to check, no
	// prompt to raise. Runs after the marker-refresh defer is armed so
	// the early exit also silences the next window of shells (they stop
	// at the freshness check without re-parsing the file). Read or
	// lookup failures fail open into the normal flow: the exit-0
	// contract reserves non-zero for genuine internal errors, and a
	// directory user must not be locked out by a broken local file.
	if noPasswd {
		if runtime.GOOS == "windows" {
			slog.Warn("--no-passwd is not supported on Windows; ignoring")
		} else if username, uerr := paths.Username(); uerr != nil {
			slog.Warn("--no-passwd: cannot resolve current user; continuing with login check", "error", uerr)
		} else if found, perr := passwd.ContainsUser(passwd.Path(), username); perr != nil {
			slog.Warn("--no-passwd: cannot read passwd file; continuing with login check", "error", perr)
		} else if found {
			slog.Debug("user has a local passwd entry; skipping login check", "user", username)
			return nil
		}
	}

	// Capture the terminal state now so the SIGINT handler can restore
	// it even if mgr.Login is mid-prompt (term.ReadPassword puts the
	// terminal into a no-echo mode that bash cannot read out of cleanly
	// on its own). If stdin isn't a TTY, GetState returns an error and
	// we simply leave savedTermState nil.
	fd := int(os.Stdin.Fd())
	var savedTermState *term.State
	if st, gerr := term.GetState(fd); gerr == nil {
		savedTermState = st
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Now start the handler goroutine. It also calls cancel() — os.Exit
	// usually wins the race, but if an in-flight Vault call happens to
	// unwind first it will see context.Canceled and the
	// loginCheckCancelled() backstops below can suppress its error
	// message before exit. The password prompt inside the LDAP flow
	// blocks in a read syscall that does not observe context
	// cancellation, so the only reliable way to honour the
	// "Ctrl+C exits immediately, no extra Enter" contract is to
	// short-circuit to os.Exit from this goroutine.
	go func() {
		select {
		case <-sigCh:
			cancel()
			if savedTermState != nil {
				_ = term.Restore(fd, savedTermState)
				fmt.Fprintln(os.Stderr)
			}
			_ = loginsuppress.Refresh(markerPath)
			os.Exit(0)
		case <-ctx.Done():
		}
	}()

	// Local-only: login-check runs from shell-startup profiles where a
	// remote fetch's latency is unacceptable, and it consumes just the
	// vault section (always local).
	cfg, _, err := loadConfigLocalOnly()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// Certificate auth: what this hook should do depends entirely on whether the
	// certificate is still usable, and that is answerable from a local file.
	//
	// While it is valid, no interactive login can ever be required — the daemon
	// re-derives an operational token from the certificate on demand — so the
	// right answer is to return immediately. That matters most under mtls+os,
	// which keeps no token at rest: the hook would otherwise find no token file
	// on every single shell start and head toward a login that is neither
	// possible nor needed. It also respects the latency budget, since a real
	// certificate login (a TLS handshake plus a hardware key operation) has no
	// business in shell startup merely to confirm something already true.
	//
	// But a certificate that is missing or expired is exactly the case this
	// command exists for. Re-issuance requires a still-valid certificate, so once
	// it lapses — a laptop left unused past its re-issue window, say — no token
	// is derivable and the host needs a fresh bootstrap, which IS interactive.
	// Returning silently there would report health on a host that cannot
	// authenticate at all, and the user would discover it later as an
	// unexplained failure. So we warn and fall through to the normal flow, which
	// performs the bootstrap.
	certBootstrapReason := ""
	// Scoped to methods that keep no token at rest, i.e. mtls+os. Plain mtls and
	// mtls+tpm still cache a token, and this hook still renews it for them —
	// short-circuiting on certificate validity there would silently stop that
	// renewal, which is a behaviour change to methods this work must not touch.
	if !cfg.Vault.BorrowOnly && !auth.PersistTokenAtRest(cfg.Vault.AuthMethod) && config.IsMTLSMethod(cfg.Vault.AuthMethod) {
		info, err := auth.InspectCertCredential(mtlsStorageDir(cfg))
		switch {
		case err != nil:
			// Present but unreadable: treat as needing attention rather than
			// assuming either state.
			certBootstrapReason = "this host's certificate credential could not be read; a fresh enrolment is needed"
		case !info.Present:
			certBootstrapReason = "this host has no certificate enrolled yet"
		case info.Expired:
			certBootstrapReason = fmt.Sprintf("this host's certificate expired at %s and can no longer be renewed; a fresh enrolment is needed",
				info.NotAfter.Format(time.RFC3339))
		default:
			slog.Debug("login-check: certificate valid, no interactive login required",
				"method", cfg.Vault.AuthMethod, "not_after", info.NotAfter.Format(time.RFC3339))
			// Refresh like every other exit past the freshness check, so
			// concurrent shells stop at the marker instead of repeating this.
			_ = loginsuppress.Refresh(markerPath)
			return nil
		}
		// Fall through with certBootstrapReason set: it replaces the default
		// notice below, and the configured flow then performs the bootstrap.
	}

	vc, err := vault.NewClient(vault.Config{
		Address:       cfg.Vault.Address,
		CACert:        cfg.Vault.CACert,
		TLSSkipVerify: cfg.Vault.TLSSkipVerify,
	})
	if err != nil {
		return fmt.Errorf("create vault client: %w", err)
	}

	tokenPath := paths.VaultTokenPath()
	token := auth.ResolveToken(tokenPath)
	// loginReason captures why we're about to drop the user into an
	// interactive login prompt — printed (yellow on a colour-capable
	// TTY) before the prompt unless --quiet is set, so a shell-startup
	// invocation doesn't surface a context-free password prompt.
	// Default covers the "no cached token" path; the branches below
	// overwrite it for the expired / revoked cases.
	loginReason := "no cached Vault token was found"
	if certBootstrapReason != "" {
		loginReason = certBootstrapReason
	}
	if token != "" {
		vc.SetToken(token)
		secret, lookupErr := vc.LookupSelf(ctx)
		if lookupErr == nil {
			// Token valid. Decide whether to renew based on how much of
			// the original TTL has been consumed.
			handled, err := handleValidToken(ctx, vc, secret)
			if err != nil {
				// Renewal failed but token still valid — already warned
				// inside handleValidToken; exit 0 anyway.
				return nil
			}
			if handled {
				return nil
			}
			loginReason = "the cached Vault token has expired"
		} else if vault.IsForbidden(lookupErr) {
			// 403: the cached token is revoked or otherwise invalid.
			// Clear it and fall through to the interactive login flow.
			vc.SetToken("")
			loginReason = "the cached Vault token is no longer valid"
		} else {
			// Backstop for context.Canceled: the SIGINT handler usually
			// wins the race and os.Exits before this point, but if
			// LookupSelf happens to unwind first we don't want a
			// cancellation message in the shell scrollback.
			if loginCheckCancelled(ctx, lookupErr) {
				return nil
			}
			// Transient Vault/TLS/network error. A shell startup hook
			// should not invent an interactive login prompt every time
			// the user opens a terminal while their VPN is reconnecting
			// — warn and exit clean, leaving the cached token in place
			// for the next shell invocation to retry.
			fmt.Fprintf(os.Stderr, "vault token check failed (will retry on next login): %v\n", lookupErr)
			return nil
		}
	}

	// No valid token: preflight Vault connectivity before falling through
	// to the configured login flow. Without this, an LDAP login would
	// prompt for the user's password and only then discover that the
	// network/TLS/Vault layer is broken — login-check is supposed to be
	// quiet on a flaky boot, not interrogate the user mid-coffee.
	// `Sys().Health` is unauthenticated and exposed on every Vault
	// install, so it's the cheapest discriminator between "Vault is
	// reachable, our token is just gone" and "Vault itself is
	// unreachable".
	healthCtx, healthCancel := context.WithTimeout(ctx, 5*time.Second)
	_, healthErr := vc.ServerHealth(healthCtx)
	healthCancel()
	if healthErr != nil {
		// Backstop for context.Canceled propagating from the outer
		// context (cancelled by the SIGINT handler). os.Exit usually
		// wins the race, but if the health probe unwinds first we
		// suppress the warning to keep shell scrollback clean.
		if loginCheckCancelled(ctx, healthErr) {
			return nil
		}
		fmt.Fprintf(os.Stderr, "vault unreachable (will retry on next login): %v\n", healthErr)
		return nil
	}

	username, err := paths.Username()
	if err != nil {
		return fmt.Errorf("resolve username: %w", err)
	}
	mgr := &auth.Manager{
		VaultClient:      vc,
		TokenFilePath:    tokenPath,
		AuthMethod:       cfg.Vault.AuthMethod,
		AuthMount:        cfg.Vault.AuthMount,
		AuthRole:         cfg.Vault.AuthRole,
		OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
		Borrower:         authBorrowChain(cfg),
		BorrowOnly:       cfg.Vault.BorrowOnly,
		Policy:           vaultPolicyConstraint(cfg),
		Username:         username,
		MTLS:             mtlsParams(cfg, username),
	}
	if !quiet {
		printLoginNotice(os.Stderr, loginReason)
	}
	if err := mgr.Login(ctx); err != nil {
		// Backstop for context.Canceled. The SIGINT handler normally
		// reaches os.Exit before mgr.Login returns, so this branch
		// only fires if a Vault-side cancellation unwinds first;
		// either way we exit silently.
		if loginCheckCancelled(ctx, err) {
			return nil
		}
		// Login was attempted and failed for an expected reason (user
		// declined, wrong password, auth method refused). Exit 0 so
		// shell startup proceeds normally; the marker (refreshed via
		// defer above) silences subsequent shells in the window.
		hours := int(window / time.Hour)
		fmt.Fprintf(os.Stderr,
			"dotvault: login-check declined or failed (%v); suppressed for %dh (rm %s to retry)\n",
			err, hours, markerPath)
		return nil
	}
	return nil
}

// handleValidToken inspects a successful LookupSelf response and decides
// whether to renew the token.
//
// Returns (handled=true, err=nil) when the token is fresh enough to leave
// alone, is non-expiring (no TTL field, or ttl<=0 without an
// expire_time), or was renewed successfully.
//
// Returns (handled=false, err=nil) when the token has actually expired
// (ttl<=0 with a concrete expire_time) — the caller falls through to the
// configured login flow.
//
// Returns (handled=true, err=non-nil) when renewal was attempted and
// failed but the cached token is still valid; the function has already
// warned with the absolute expiry time and the caller should exit clean.
func handleValidToken(ctx context.Context, vc *vault.Client, secret *vaultapi.Secret) (bool, error) {
	ttlSec, ok := readSecondsField(secret.Data, "ttl")
	if !ok {
		// No TTL field at all — non-expiring (e.g. root). Nothing to do.
		return true, nil
	}
	ttl := time.Duration(ttlSec) * time.Second
	if ttl <= 0 {
		// Vault commonly returns ttl=0 for non-expiring tokens (root,
		// service tokens minted without a TTL). A concrete expire_time
		// alongside ttl=0 means the token has actually expired —
		// surface that to the caller so login-check drops to the
		// configured login flow. Mirrors the lifecycle manager's
		// handling of the same shape.
		if secret.Data["expire_time"] == nil {
			return true, nil
		}
		return false, nil
	}
	creationTTLSec, _ := readSecondsField(secret.Data, "creation_ttl")
	creationTTL := time.Duration(creationTTLSec) * time.Second

	renewableRaw, _ := secret.Data["renewable"]
	renewable, _ := renewableRaw.(bool)

	// If we have a creation TTL, compare remaining TTL against half of
	// it. Otherwise fall back to "remaining ttl > 15m means fresh", which
	// matches the daemon's renewal heuristic for tokens with unknown
	// creation TTL.
	threshold := creationTTL / 2
	if creationTTL == 0 {
		threshold = 15 * time.Minute
	}

	if ttl > threshold {
		// Still in the fresh half — nothing to do.
		return true, nil
	}

	if !renewable {
		fmt.Fprintf(os.Stderr, "vault token is past halfway (%s remaining) and not renewable; expires %s\n",
			ttl.Truncate(time.Second), absoluteExpiry(ttl))
		return true, nil
	}

	renew := func(ctx context.Context) error {
		_, err := vc.RenewSelf(ctx, 0)
		return err
	}
	if err := renewTokenWithProgress(ctx, renew, os.Stderr); err != nil {
		// Backstop for context.Canceled (the SIGINT handler cancels
		// the outer context before os.Exit, but the race usually goes
		// to os.Exit). If RenewSelf does happen to unwind first, exit
		// silently and leave the cached token alone — it's still valid,
		// just not yet renewed this session.
		if loginCheckCancelled(ctx, err) {
			return true, err
		}
		fmt.Fprintf(os.Stderr, "token is still valid but nearing expiry: %s remaining, expires %s\n",
			ttl.Truncate(time.Second), absoluteExpiry(ttl))
		return true, err
	}
	return true, nil
}

// renewProgressTick is the interval between progress dots emitted while a
// token renewal is in flight. Small enough that a slow renewal feels
// responsive, large enough that the dots read as a deliberate "working…"
// animation rather than a stutter.
const renewProgressTick = 400 * time.Millisecond

// renewTokenWithProgress runs renew while keeping the user informed that
// something is happening. login-check frequently runs at shell startup,
// and a token renewal can block for a noticeable beat against a slow or
// distant Vault — with no output the terminal looks hung (the user
// reported exactly this). We print a prefix, emit a dot every
// renewProgressTick while the renewal is in flight, and finish the line
// with the outcome, all on a single line: a successful renewal reads as
//
//	Vault token needs extending... renewed.
//
// The dot animation is gated on w being the real stderr TTY; piped output
// and test buffers get the prefix, a static ellipsis, and the outcome with
// no interstitial ticking so captured logs stay on one tidy line.
//
// On failure the line ends with " failed: <err>" and the error is
// returned for the caller to add its own follow-up detail. On Ctrl+C the
// select observes ctx cancellation directly and returns ctx.Err() at once
// — without writing an outcome and without waiting for renew to unwind —
// so the dots stop immediately and the SIGINT handler is left to own the
// terminating newline and the exit rather than racing a second write onto
// the dangling line.
//
// renew is injected (rather than taking the Vault client directly) so the
// presentation stays decoupled from Vault plumbing and is unit-testable
// with a fake. It must honour ctx. The done channel is buffered so the
// renew goroutine's send never blocks: if this function has already
// returned on cancellation, the goroutine still runs until renew unwinds
// (promptly, since renew honours ctx) and then exits cleanly rather than
// blocking forever on an unread channel.
func renewTokenWithProgress(ctx context.Context, renew func(context.Context) error, w io.Writer) error {
	fmt.Fprint(w, "Vault token needs extending")

	done := make(chan error, 1)
	go func() { done <- renew(ctx) }()

	var err error
	if w == os.Stderr && term.IsTerminal(int(os.Stderr.Fd())) {
		// Anchor the ellipsis with an immediate dot so even an
		// instantaneous renewal reads coherently, then tick for as long
		// as the renewal is in flight.
		fmt.Fprint(w, ".")
		ticker := time.NewTicker(renewProgressTick)
		defer ticker.Stop()
		for waiting := true; waiting; {
			select {
			case err = <-done:
				waiting = false
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
				fmt.Fprint(w, ".")
			}
		}
	} else {
		fmt.Fprint(w, "...")
		select {
		case err = <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if err != nil {
		if loginCheckCancelled(ctx, err) {
			return err
		}
		fmt.Fprintf(w, " failed: %v\n", err)
		return err
	}
	fmt.Fprintln(w, " renewed.")
	return nil
}

// loginCheckCancelled reports whether err is a context-cancellation.
// The login-check SIGINT handler primarily exits via os.Exit(0), but it
// also cancel()s the outer context — this helper is a backstop at every
// in-flight Vault call site for the rare race where the call unwinds
// before os.Exit lands, suppressing the would-be warning so shell
// startup scrollback stays clean.
func loginCheckCancelled(ctx context.Context, err error) bool {
	if errors.Is(ctx.Err(), context.Canceled) {
		return true
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	return false
}

// readSecondsField proxies vault.ReadSecondsField, kept as an
// unexported package-local alias so the login-check call sites
// stay readable.
func readSecondsField(data map[string]any, key string) (int64, bool) {
	return vault.ReadSecondsField(data, key)
}

func absoluteExpiry(ttl time.Duration) string {
	return time.Now().Add(ttl).Format(time.RFC3339)
}

func authenticate(ctx context.Context, cfg *config.Config) (string, *vault.Client, error) {
	username, err := paths.Username()
	if err != nil {
		return "", nil, fmt.Errorf("resolve username: %w", err)
	}

	vc, err := vault.NewClient(vault.Config{
		Address:       cfg.Vault.Address,
		CACert:        cfg.Vault.CACert,
		TLSSkipVerify: cfg.Vault.TLSSkipVerify,
	})
	if err != nil {
		return "", nil, fmt.Errorf("create vault client: %w", err)
	}

	mgr := &auth.Manager{
		VaultClient:      vc,
		TokenFilePath:    paths.VaultTokenPath(),
		AuthMethod:       cfg.Vault.AuthMethod,
		AuthMount:        cfg.Vault.AuthMount,
		AuthRole:         cfg.Vault.AuthRole,
		OIDCCallbackPort: cfg.Vault.OIDCCallbackPort,
		Borrower:         authBorrowChain(cfg),
		BorrowOnly:       cfg.Vault.BorrowOnly,
		Policy:           vaultPolicyConstraint(cfg),
		Username:         username,
		MTLS:             mtlsParams(cfg, username),
	}

	if err := mgr.Authenticate(ctx); err != nil {
		return "", nil, fmt.Errorf("authenticate: %w", err)
	}

	return username, vc, nil
}

// newRegExportCmd defines the `reg-export` subcommand which mirrors
// regedit's `/e` direction: pull a .reg representation of the dotvault
// policy out of the registry world and into a user-facing form. The
// default form is YAML; --regedit re-emits the canonicalised .reg.
func newRegExportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reg-export [config.reg]",
		Short: "Export a Windows .reg file as YAML (default) or canonical .reg",
		Long: `Read a Windows Registry .reg file representing dotvault policy under
HKLM\SOFTWARE\Policies\goodtune\dotvault and emit its contents in the requested
form. The default output is the equivalent dotvault YAML configuration;
pass --regedit to re-emit the .reg in its canonical Windows Registry
Editor v5 form (--ascii alongside --regedit selects the plain-text
variant).

The input .reg may be either UTF-16LE with BOM (the canonical
regedit.exe format) or plain text/UTF-8; the encoding is detected
automatically.

The input may be supplied as a positional argument or via stdin (when
the argument is "-" or omitted). YAML output is fully validated
through the standard config loader before being returned, so malformed
registry exports surface as clear errors rather than silently
producing partial configs.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runRegExport,
	}
	cmd.Flags().StringVarP(&flagRegOutput, "output", "o", "", "write to file instead of stdout")
	cmd.Flags().BoolVar(&flagRegRegedit, "regedit", false, "emit canonical .reg instead of YAML")
	cmd.Flags().BoolVar(&flagRegASCII, "ascii", false, "with --regedit, emit unencoded plain text instead of UTF-16LE")

	// Hide the inherited --config flag from this subcommand's help.
	// reg-export takes a .reg input via positional path or stdin and
	// has no use for --config (which selects a YAML file for the other
	// subcommands). Showing it would be a UX footgun. We restore the
	// original Hidden state after rendering so other subcommands' help
	// continues to advertise --config normally.
	defaultHelp := cmd.HelpFunc()
	cmd.SetHelpFunc(func(c *cobra.Command, args []string) {
		if cfg := c.InheritedFlags().Lookup("config"); cfg != nil {
			wasHidden := cfg.Hidden
			cfg.Hidden = true
			defer func() { cfg.Hidden = wasHidden }()
		}
		defaultHelp(c, args)
	})
	return cmd
}

func runRegExport(cmd *cobra.Command, args []string) error {
	setupLogging()

	// reg-export reads a .reg file (positional path or stdin) — the
	// inherited --config flag does not apply here. Reject the
	// combination explicitly rather than silently ignoring it, so a
	// user expecting --config to select the input gets clear feedback.
	if flagConfig != "" {
		return fmt.Errorf("--config does not apply to reg-export; pass the .reg path as a positional argument or stdin")
	}

	// --ascii is only meaningful in the .reg pass-through path; YAML
	// output has no UTF-16LE encoding to opt out of. Reject the
	// combination explicitly so a user who expected ASCII .reg doesn't
	// silently get YAML instead.
	if flagRegASCII && !flagRegRegedit {
		return fmt.Errorf("--ascii is only valid with --regedit")
	}

	var input []byte
	var err error
	switch {
	case len(args) == 0 || args[0] == "-":
		input, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
	default:
		input, err = os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("read input: %w", err)
		}
	}

	cfg, err := regfile.Parse(input)
	if err != nil {
		return fmt.Errorf("parse reg file: %w", err)
	}

	var data []byte
	if flagRegRegedit {
		// Pass-through .reg: parse then re-render. Round-tripping through
		// the parser catches malformed input and normalises wrapping.
		if flagRegASCII {
			text, err := regfile.GenerateText(cfg)
			if err != nil {
				return fmt.Errorf("render reg file: %w", err)
			}
			data = []byte(text)
		} else {
			out, err := regfile.Generate(cfg)
			if err != nil {
				return fmt.Errorf("render reg file: %w", err)
			}
			data = out
		}
	} else {
		yamlData, err := regfile.MarshalYAML(cfg)
		if err != nil {
			return fmt.Errorf("render yaml: %w", err)
		}
		// Validate the YAML through the same loader path the daemon uses
		// at startup, so reg-export surfaces config-level errors (missing
		// rules, bad formats, non-loopback web.listen) rather than emitting
		// YAML the daemon would later reject. We round-trip through the
		// loader by writing to a temp file, since config.Load is the
		// single entry point that runs (*Config).validate.
		if err := validateYAML(yamlData); err != nil {
			return fmt.Errorf("exported config is not valid: %w", err)
		}
		data = yamlData
	}

	if flagRegOutput == "" || flagRegOutput == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	// Match the 0600 convention used by other dotvault-managed files: the
	// output can include enrolment settings or other potentially sensitive
	// material that should not be world-readable.
	return os.WriteFile(flagRegOutput, data, 0600)
}

// newRegImportCmd defines the `reg-import` subcommand which mirrors
// regedit's `/s` direction: take a hand-edited YAML config and cast it
// into the .reg form a Windows admin would import into the registry
// (e.g. via Group Policy Preferences or `regedit.exe /s`).
func newRegImportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reg-import [config.yaml]",
		Short: "Convert a YAML config into a Windows .reg file",
		Long: `Convert a dotvault YAML configuration file into a Windows Registry
.reg file targeting HKLM\SOFTWARE\Policies\goodtune\dotvault.

The input config path may be supplied as a positional argument or via the
inherited --config flag; the positional argument takes precedence when
both are given. If neither is supplied the platform-specific system
config path is used, matching the other dotvault subcommands.

The resulting file can be applied with regedit.exe /s, deployed via Group
Policy Preferences, or imported manually. By default the output is encoded
as UTF-16LE with BOM, matching the canonical format produced by regedit.exe.
Pass --ascii for a plain-text variant suitable for diffing or piping
through other tools.

The YAML file is fully validated before conversion; conversion errors out
on any problem the daemon would normally reject at load time.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runRegImport,
	}
	cmd.Flags().StringVarP(&flagImportOutput, "output", "o", "", "write to file instead of stdout")
	cmd.Flags().BoolVar(&flagRegASCII, "ascii", false, "emit unencoded plain text instead of UTF-16LE")
	return cmd
}

func runRegImport(cmd *cobra.Command, args []string) error {
	setupLogging()

	path := flagConfig
	if len(args) == 1 {
		path = args[0]
	}
	if path == "" {
		path = paths.SystemConfigPath()
	}

	// reg-import deliberately reads the YAML file, not the registry, so we
	// use config.Load rather than config.LoadSystem (the latter would
	// short-circuit to the registry on Windows when GPO keys are present).
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	var data []byte
	if flagRegASCII {
		text, err := regfile.GenerateText(cfg)
		if err != nil {
			return fmt.Errorf("render reg file: %w", err)
		}
		data = []byte(text)
	} else {
		out, err := regfile.Generate(cfg)
		if err != nil {
			return fmt.Errorf("render reg file: %w", err)
		}
		data = out
	}

	if flagImportOutput == "" || flagImportOutput == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	// Match the 0600 convention used by other dotvault-managed files: the
	// rendered .reg can include enrolment settings or other potentially
	// sensitive material that should not be world-readable.
	return os.WriteFile(flagImportOutput, data, 0600)
}

// validateYAML feeds rendered YAML through config.Load so that reg-export
// surfaces validation failures (missing rules, bad formats, non-loopback
// web.listen, etc.) before writing or printing the output. A temp file
// is used because config.Load is the single entry point that runs
// (*Config).validate; the indirection avoids duplicating validation
// logic here.
func validateYAML(data []byte) error {
	tmp, err := os.CreateTemp("", "dotvault-validate-*.yaml")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if _, err := config.Load(tmpPath); err != nil {
		return err
	}
	return nil
}

// isStderrTerminal reports whether stderr is connected to a TTY, used to
// pick the slog text vs JSON handler at startup.
func isStderrTerminal() bool {
	return term.IsTerminal(int(os.Stderr.Fd()))
}

// printLoginNotice tells the user why dotvault is about to interrupt
// them with an authentication prompt. A profile-script-triggered
// login-check would otherwise present a context-free password prompt
// to a user who didn't ask for one — printing the reason first gives
// them a chance to either consent or Ctrl-C out.
//
// Yellow on a colour-capable TTY, plain text otherwise (so log
// captures, piped output, and dumb terminals stay readable). Honours
// NO_COLOR. Enables ENABLE_VIRTUAL_TERMINAL_PROCESSING on Windows for
// the duration so the ANSI sequence renders rather than printing as
// literal text on conhost; matches the convention used by the enrol
// picker (cmd/dotvault/enrol.go).
//
// Writes to w (passed in so tests can capture output). Colour is gated
// on the writer being os.Stderr — anything else (a *bytes.Buffer in
// tests, stderr piped into a logger) gets plain text regardless of
// the host terminal's capability.
func printLoginNotice(w io.Writer, reason string) {
	msg := fmt.Sprintf("dotvault: %s — starting Vault login flow...", reason)
	if w != os.Stderr || !stderrSupportsColour() {
		fmt.Fprintln(w, msg)
		return
	}
	restore := enableVTOutput(os.Stderr)
	defer restore()
	fmt.Fprintf(w, "\x1b[33m%s\x1b[0m\n", msg)
}

// stderrSupportsColour reports whether the current stderr is safe to
// emit ANSI colour to: a real TTY with NO_COLOR unset (per
// https://no-color.org). Used by printLoginNotice; takes no arguments
// because the only meaningful question is about os.Stderr specifically.
func stderrSupportsColour() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return term.IsTerminal(int(os.Stderr.Fd()))
}

// isInteractive reports whether stdin is connected to a TTY, i.e. whether
// the daemon can prompt the user for credentials, MFA passcodes, etc.
// mtlsParams builds the cert-auth parameters for the auth.Manager. It returns
// nil unless auth_method drives the cert-auth flow (mtls / mtls+tpm / mtls+os),
// so the LDAP/OIDC/token paths are unaffected. StorageDir defaults to
// {cache_dir}/mtls.
// mtlsStorageDir resolves where the certificate credential envelope lives,
// applying the same default as mtlsParams so callers that only need to inspect
// it (status, login-check) agree with the flow that writes it.
func mtlsStorageDir(cfg *config.Config) string {
	if d := cfg.Vault.MTLS.StorageDir; d != "" {
		return d
	}
	return filepath.Join(paths.CacheDir(), "mtls")
}

func mtlsParams(cfg *config.Config, username string) *auth.MTLSParams {
	// Under borrow_only, auth_method (and therefore vault.mtls) is ignored
	// entirely — see config.VaultConfig.BorrowOnly — so this must return nil
	// even when auth_method happens to be a cert method, e.g. because it is
	// shared with a non-borrow-only deployment of the same base config.
	// Every caller of mtlsParams that wires cert-specific behaviour (startup
	// dispatch, unattended recovery, the periodic reissue check) keys off
	// this nil, so gating here is what keeps that behaviour off for every
	// one of them without repeating the check at each call site.
	if cfg.Vault.BorrowOnly || !config.IsMTLSMethod(cfg.Vault.AuthMethod) {
		return nil
	}
	m := cfg.Vault.MTLS
	storageDir := mtlsStorageDir(cfg)
	return &auth.MTLSParams{
		VaultAddress:    cfg.Vault.Address,
		CACert:          cfg.Vault.CACert,
		TLSSkipVerify:   cfg.Vault.TLSSkipVerify,
		Method:          cfg.Vault.AuthMethod,
		BootstrapMethod: m.BootstrapMethod,
		BootstrapMount:  m.BootstrapMount,
		CertMount:       m.CertMount,
		CertRole:        m.CertRole,
		PKIMount:        m.PKIMount,
		PKIRole:         m.PKIRole,
		KeyType:         m.KeyType,
		KeyBits:         m.KeyBits,
		CommonName:      m.CommonName,
		TTL:             m.TTL,
		ReissueBefore:   m.ReissueBeforeDur,
		// Resolve the tri-state here: MTLSParams carries settled values, so
		// internal/auth never re-derives what an unset field meant. Inverted to
		// match the param's negative spelling, which keeps its zero value the
		// safe one for the other sites that build this struct.
		SkipRevokeSuperseded: !m.RevokeSupersededEnabled(),
		SealToPCRs:           m.SealToPCRs,
		StorageDir:           storageDir,
		BYOCert:              m.BYO.Cert,
		BYOKey:               m.BYO.Key,
	}
}

// vaultPolicyConstraint projects the vault config's least-privilege policy
// settings onto the auth.PolicyConstraint the auth manager consults when
// downscoping a freshly-minted login token. Centralised so every auth.Manager
// construction site wires the same source of truth.
func vaultPolicyConstraint(cfg *config.Config) auth.PolicyConstraint {
	return auth.PolicyConstraint{
		Policies:        cfg.Vault.Policies,
		NoDefaultPolicy: cfg.Vault.NoDefaultPolicy,
	}
}

// notifyBootstrapURL surfaces the web UI address as a desktop notification
// when the browser could not be opened for a certificate bootstrap. It is the
// last resort for a GUI-subsystem daemon (dotvaultw.exe), which has no stderr
// a user will ever read and no tray icon yet at this point in startup.
//
// Every failure here is swallowed to a debug log: the bootstrap is already
// usable by anyone who visits the URL, and a missing notification daemon must
// not be the thing that stops a host enrolling.
func notifyBootstrapURL(url string) {
	msg, err := notify.NewMessage("attention", "dotvault: sign in to enrol this host",
		"Open "+url+" to complete the one-time certificate enrolment.", url)
	if err != nil {
		slog.Debug("could not build bootstrap notification", "error", err)
		return
	}
	if err := notify.Send(msg); err != nil {
		slog.Debug("could not raise bootstrap notification", "error", err)
	}
}

// bootstrapMethodForWeb reports the login method the web login view presents
// for the one-time mTLS certificate bootstrap ("ldap" or "oidc"), or "" when
// the configured auth method is not certificate auth and no bootstrap exists.
//
// validateMTLS defaults BootstrapMethod to "oidc" and rejects anything other
// than ldap/oidc, so a non-empty result here is always one the login view can render.
func bootstrapMethodForWeb(cfg *config.Config) string {
	if cfg.Vault.BorrowOnly || !config.IsMTLSMethod(cfg.Vault.AuthMethod) {
		return ""
	}
	return cfg.Vault.MTLS.BootstrapMethod
}

// bootstrapMountForWeb reports the auth mount the certificate bootstrap logs in
// against (vault.mtls.bootstrap_mount), or "" when the configured auth method is
// not certificate auth.
//
// This is deliberately NOT vault.auth_mount: the CLI bootstrap logs in against
// the bootstrap mount (runBootstrap sets AuthMount from MTLS.BootstrapMount), so
// a deployment whose bootstrap mount differs from its operational one would
// otherwise have the CLI and the browser hitting different Vault paths for the same
// config. Empty is fine — Server.loginMount falls back to the method default.
func bootstrapMountForWeb(cfg *config.Config) string {
	if cfg.Vault.BorrowOnly || !config.IsMTLSMethod(cfg.Vault.AuthMethod) {
		return ""
	}
	return cfg.Vault.MTLS.BootstrapMount
}

func isInteractive() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// effectivePersistTokenAtRest reports whether this host's token file is a
// valid source (reuse candidate, manual-override watch target) once
// vault.borrow_only is folded in. auth.PersistTokenAtRest alone answers a
// narrower question — does auth_method's own no-persist guarantee (mtls+os)
// apply — but under borrow_only that guarantee is moot regardless of what
// auth_method is set to: it is ignored entirely (see
// config.VaultConfig.BorrowOnly), so no cert flow exists that would need the
// file kept clear for it, and the file reverts to being an ordinary
// candidate. Every cmd/dotvault site that decides whether to read or watch
// the token file for reuse purposes should call this rather than
// auth.PersistTokenAtRest directly.
func effectivePersistTokenAtRest(cfg *config.Config) bool {
	return cfg.Vault.BorrowOnly || auth.PersistTokenAtRest(cfg.Vault.AuthMethod)
}

// headlessTokenPath returns the token path waitForHeadlessToken should watch,
// or "" under an auth method that keeps no token at rest — the headless idle
// must not adopt a file that method has undertaken never to use.
//
// borrowOnly overrides that: under vault.borrow_only, auth_method (mtls+os
// included) is ignored entirely — see config.VaultConfig.BorrowOnly — so
// there is no cert flow whose no-persist guarantee a watched file could
// undermine, and the token file remains a normal manual-override candidate
// regardless of what auth_method happens to be set to.
func headlessTokenPath(method, tokenPath string, borrowOnly bool) string {
	if borrowOnly {
		return tokenPath
	}
	if !auth.PersistTokenAtRest(method) {
		return ""
	}
	return tokenPath
}

// waitForHeadlessToken blocks until a usable Vault token becomes available —
// either written to tokenPath (by an external facility such as a login profile
// running `dotvault login`) or borrowable from pool (a nil pool disables the
// borrow) — or ctx is cancelled. An empty tokenPath likewise disables the file
// half, which is how a no-persist auth method (auth.PersistTokenAtRest) idles
// on the peer sockets alone rather than adopting a file it has just guaranteed
// will not be used.
// Returns true once a candidate validates against Vault and is set on vc;
// false if ctx is cancelled first. The token-file watch is registered
// synchronously before the first read so a token written during startup cannot
// be missed; the peer sockets are covered by the pool's own watcher, which
// runDaemon starts and which fires through peerChanged (published below, and
// unpublished on the way out so a wake cannot reach a dead channel).
//
// denyList suppresses candidates Vault has already rejected. Without it this
// loop re-presented the same expired token file to lookup-self every 10s for as
// long as the daemon idled — which, on a host whose token expired while nobody
// was around to write a new one, is indefinitely. A watcher event clears the
// suppression, so a rewritten file is retried immediately; a poll-only platform
// (no inotify) still picks up a rewrite, because the cache is keyed on the
// token's value and a new token is simply not in it. May be nil.
func waitForHeadlessToken(ctx context.Context, vc *vault.Client, tokenPath string, pool peer.Borrower, peerChanged *atomic.Pointer[func()], denyList *auth.TokenDenylist) bool {
	// The watcher goroutines below can outlive a *successful* return: a token
	// arrives while the parent ctx is still live, so cancellation can't be
	// what stops them. Give them a child context we cancel on the way out, and
	// make closing the inotify fd each goroutine's own responsibility (defer
	// inside the goroutine). Closing the fd here, from the parent, while Run
	// is still blocked in Poll/Read would be a use-after-close and risk the
	// fd number being reused by a later open while the orphaned goroutine
	// still reads it.
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()

	wake := make(chan struct{}, 1)
	notify := func() {
		// A watcher fired: the token file was written, or a peer socket
		// appeared. Either way the credential situation may have changed, so
		// drop the suppressions and let the retry below try everything again —
		// including a token whose bytes are unchanged, since Vault's reason for
		// rejecting it may have been server-side. A still-bad token is
		// re-suppressed on the spot.
		denyList.Clear(ctx)
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	// Publish the wake as the pool watcher's destination while this idle owns
	// the daemon, and withdraw it on the way out: runDaemon replaces it with the
	// lifecycle manager's NeedsReauth-gated re-borrow, and a wake delivered to a
	// channel nobody is reading again would be a silent leak of an event that
	// should have reached lm.
	peerChanged.Store(&notify)
	defer peerChanged.Store(nil)

	if tokenPath == "" {
		// No-persist method: nothing to watch, and filepath.Dir("") would
		// otherwise put an inotify watch on the working directory.
		slog.Debug("token-file watch skipped; this auth method keeps no token at rest")
	} else if tw, err := tokenwatch.New(tokenPath, notify); err != nil {
		slog.Warn("token-file watcher unavailable; polling for a token instead", "error", err)
	} else {
		go func() {
			defer tw.Close()
			if err := tw.Run(watchCtx); err != nil && watchCtx.Err() == nil {
				slog.Warn("token-file watcher stopped while waiting for token", "error", err)
			}
		}()
	}

	// adopt validates a candidate token and, on success, leaves it set on vc.
	// On failure it restores the previous token so the caller's state is
	// unchanged. This runs before the lifecycle manager, SSH agent,
	// refresh/watch managers and sync loop start (all further down runDaemon),
	// and only in the non-web branch — so vc has no other concurrent user here.
	// The brief window where an unvalidated candidate token is live on the
	// client (SetToken → LookupSelf → restore-on-failure) is therefore
	// single-threaded and matches LifecycleManager.tryReload's pattern.
	adopt := func(candidate string) bool {
		if candidate == "" || candidate == vc.Token() {
			return false
		}
		if denyList.Denied(ctx, candidate) {
			// Vault has already rejected exactly this token and nothing has
			// happened since to suggest a different answer.
			return false
		}
		previous := vc.Token()
		vc.SetToken(candidate)
		if _, lookupErr := vc.LookupSelf(ctx); lookupErr != nil {
			vc.SetToken(previous)
			denyList.NoteRejection(ctx, candidate, lookupErr)
			// A cancelled parent ctx (clean shutdown) can race the wake /
			// ticker select arms below and land here with a context.Canceled
			// lookup error — select picks a ready case at random, so
			// ctx.Done() isn't guaranteed to win. That's shutdown, not a bad
			// token, so suppress the misleading "candidate is invalid"
			// warning; the next loop iteration observes ctx.Done() and returns.
			if ctx.Err() == nil {
				slog.Warn("candidate vault token is invalid; continuing to wait", "error", lookupErr)
			}
			return false
		}
		return true
	}

	var lastReadErrMsg string
	tryPromote := func() bool {
		if tokenPath == "" {
			return false // no-persist method; the socket borrow answers instead
		}
		fileToken, readErr := auth.ReadTokenFile(tokenPath)
		if readErr != nil {
			// ReadTokenFile returns ("", nil) for a missing file, so a
			// non-nil error means the file exists but is unreadable (bad
			// permissions, IO error) — actionable, unlike the normal
			// "not written yet" state. De-duplicate so a persistent fault
			// doesn't warn on every 10s tick; re-log only when the error
			// first appears or its text changes.
			if msg := readErr.Error(); msg != lastReadErrMsg {
				slog.Warn("cannot read vault token file; will keep waiting", "error", readErr, "path", tokenPath)
				lastReadErrMsg = msg
			}
			return false
		}
		lastReadErrMsg = ""
		return adopt(fileToken)
	}

	// tryAcquire prefers a locally-written token (file/env) over a borrowed one,
	// mirroring LifecycleManager.tryReload's candidate ordering, then falls back
	// to borrowing from the peer pool. Best-effort: a missing/stale socket
	// yields no candidate.
	tryAcquire := func() bool {
		if tryPromote() {
			return true
		}
		if pool == nil {
			// peer.Borrower is an interface, so unlike *peer.Pool it is not
			// nil-receiver safe: a host with no peer sockets configured
			// passes nil and idles on the token file alone.
			return false
		}
		if sockToken, source := pool.Borrow(ctx); sockToken != "" {
			if adopt(sockToken) {
				slog.Info("using vault token borrowed from peer socket", "socket", source)
				return true
			}
		}
		return false
	}

	if tryAcquire() {
		return true
	}

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-wake:
			if tryAcquire() {
				return true
			}
		case <-ticker.C:
			if tryAcquire() {
				return true
			}
		}
	}
}

// initObservability builds an observability.Provider from the loaded
// configuration, scoped by a short timeout so a misconfigured or
// unreachable collector can't stall daemon startup. Always returns a
// non-nil provider — on Init failure it returns the no-op variant so
// the caller can defer Shutdown unconditionally. Shared between
// runDaemon and runSync because divergence between the two call
// sites had been a real source of regressions.
func initObservability(ctx context.Context, cfg config.ObservabilityConfig) *observability.Provider {
	initCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Layer the per-signal overrides onto the shared fields here — the
	// config package owns those semantics (ResolveSignal) and the
	// observability package deliberately consumes only resolved values.
	warnSharedHeadersToOverriddenEndpoint(cfg)
	deprecated := warnDeprecatedObservabilityConfig(cfg)
	metrics := cfg.MetricsSignal()
	logs := cfg.LogsSignal()
	provider, err := observability.Init(initCtx, observability.Config{
		Enabled: cfg.Enabled,
		Metrics: observability.Signal{
			Enabled:     metrics.Enabled,
			Endpoint:    metrics.Endpoint,
			Protocol:    metrics.Protocol,
			Insecure:    metrics.Insecure,
			Headers:     metrics.Headers,
			Temporality: metrics.Temporality,
		},
		Logs: observability.Signal{
			Enabled:  logs.Enabled,
			Endpoint: logs.Endpoint,
			Protocol: logs.Protocol,
			Insecure: logs.Insecure,
			Headers:  logs.Headers,
			// Temporality deliberately not copied: metrics-only, and
			// validation already rejects it on the logs block.
		},
		ExportInterval: cfg.ExportInterval,
		ServiceVersion: version,
	})
	if err != nil {
		// Telemetry must never take the daemon down. Log loudly and
		// continue with a no-op provider so instrument call sites
		// stay safe.
		slog.Error("failed to initialise observability, continuing without OTLP export (metrics and logs)", "error", err)
		return &observability.Provider{}
	}
	// The counter half of the deprecation report waits for a successful
	// Init — before that the instruments are bound to the no-op meter and
	// the increments would vanish. The WARN half deliberately ran earlier,
	// Init outcome regardless: an operator with a broken collector is
	// exactly the operator who must not miss the migration pointer.
	for _, field := range deprecated {
		observability.RecordDeprecatedConfig(ctx, field)
	}
	return provider
}

// warnDeprecatedObservabilityConfig surfaces stage one of the shared-field
// deprecation (#140): the top-level endpoint/protocol/insecure/headers layer
// is being retired in favour of the per-signal metrics:/logs: blocks. Each
// deprecated field in active use draws one WARN naming its replacement, and
// the returned list feeds one dotvault.config.deprecated increment per field
// once Init has bound the real meter — so an operator sees the migration
// pointer locally even when the collector is down, and a fleet's collector
// can measure how much of it still depends on the shared layer before the
// removal release ships. Gated on the master switch: with observability
// disabled the fields are inert and there is no exporter for the metric.
func warnDeprecatedObservabilityConfig(cfg config.ObservabilityConfig) []string {
	if !cfg.Enabled {
		return nil
	}
	deprecated := cfg.DeprecatedSharedFields()
	if len(deprecated) == 0 {
		return nil
	}
	slog.Warn("deprecated shared observability fields in use; move these settings into the per-signal metrics:/logs: blocks (or the standard OTEL_EXPORTER_OTLP_* env vars) — the shared exporter fields will be removed in a future release",
		"fields", strings.Join(deprecated, ", "))
	return deprecated
}

// warnSharedHeadersToOverriddenEndpoint flags the cross-backend credential
// pitfall the wholesale-replace header semantics can't catch on their own: a
// per-signal block that redirects the endpoint without setting its own
// headers inherits the shared map — typically a bearer token minted for the
// shared backend — and sends it to the new one. That can be intended (same
// vendor, different route), so this warns rather than fails; an explicit
// per-signal `headers:` (`{}` for none) states the intent and silences it.
// The endpoint is loggable; the header values never are.
func warnSharedHeadersToOverriddenEndpoint(cfg config.ObservabilityConfig) {
	if !cfg.Enabled || len(cfg.Headers) == 0 {
		return
	}
	for _, sig := range []struct {
		name string
		s    config.ObservabilitySignalConfig
	}{
		{"metrics", cfg.Metrics},
		{"logs", cfg.Logs},
	} {
		enabled := sig.s.Enabled == nil || *sig.s.Enabled
		if enabled && sig.s.Endpoint != "" && sig.s.Endpoint != cfg.Endpoint && sig.s.Headers == nil {
			slog.Warn("observability signal overrides the endpoint but inherits the shared headers; the shared credentials will be sent to the overridden endpoint — set headers on the signal (an empty map sends none) if that is not intended",
				"signal", sig.name,
				"endpoint", sig.s.Endpoint)
		}
	}
}

// shutdownObservability flushes and tears down the MeterProvider
// behind p with a bounded timeout. Paired with initObservability so
// runDaemon and runSync share the same shutdown contract.
func shutdownObservability(p *observability.Provider) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		slog.Warn("observability shutdown error", "error", err)
	}
}

// isGUIBinary reports whether the running executable is the GUI-subsystem
// Windows variant (dotvaultw.exe). The two Windows binaries are built from
// the same source with a different PE subsystem flag; the GUI build is
// launched by double-click / Start Menu shortcut and must default to the
// daemon because there's no console to show help on. Both `/` and `\` are
// treated as path separators so the check behaves identically when run
// from a Linux-hosted test suite and on Windows itself.
func isGUIBinary(arg0 string) bool {
	name := arg0
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.ToLower(name)
	name = strings.TrimSuffix(name, ".exe")
	return name == "dotvaultw"
}
