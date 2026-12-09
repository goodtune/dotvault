package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goodtune/dotvault/internal/config"
	"github.com/goodtune/dotvault/internal/logins"
)

// The browser extension surface: /api/v1/browser/.
//
// Everything else this server answers is asked either by a page it rendered
// itself or by a local process. These four endpoints are asked by a *foreign
// origin* — a browser extension — and answer with website passwords, so they
// have a posture of their own:
//
//   - They exist only when browser.enabled, and only on a daemon with the
//     loopback listener (a browser cannot reach a Unix socket).
//   - Every request must carry an Origin that is one of
//     browser.extension_origins. Extension origins use schemes a web page
//     cannot claim, and in a browser it is the browser — not the page —
//     that writes the header, so a hostile site cannot produce one. An
//     absent Origin is refused too: nothing that is not a browser has any
//     business here, and a local process that wants a secret already has
//     `dotvault kv`.
//   - The gate is a control on *browsers*, and only that. A local process
//     can write any Origin it likes, here or over the API socket (the two
//     listeners share one mux, so with api.enabled these routes answer
//     there as well). That grants nothing new: the same process can already
//     read every secret through /api/v1/secrets/ and borrow the token.
//   - Every endpoint is a POST, including the two that only read. Chrome
//     does not attach Origin to a GET an extension sends to a host it holds
//     permission for, so a GET could not be gated on the header at all.
//   - There is no CSRF token. The token store exists to stop a cross-site
//     page spending the user's authority; the exact-origin check already
//     refuses every cross-site page, and it does so before any handler runs.
//   - The extension is given logins, never the Vault token: nothing here
//     returns it, and the folder binding in internal/logins means no request
//     can name a secret outside the logins folder.
//
// Log lines carry the login's name and the site's host. Never a username, a
// password, or a full URL.

// loginService is what the handlers need from internal/logins; narrowed to
// an interface so the gate and the status mapping are testable without Vault.
type loginService interface {
	Match(ctx context.Context, origin string) ([]logins.Login, error)
	Fill(ctx context.Context, name, origin string) (username, password string, err error)
	Save(ctx context.Context, req logins.SaveRequest) (string, error)
}

const (
	// browserBodyLimit bounds a request body. The largest legitimate one is
	// a save: an origin, a name and two credentials.
	browserBodyLimit = 64 << 10

	// browserTimeout bounds the Vault work behind one request.
	browserTimeout = 30 * time.Second
)

// registerBrowserRoutes adds the extension endpoints. Called only when the
// section is enabled and there is a loopback listener to reach them on, so a
// daemon that has not opted in answers 404 — indistinguishable from a build
// that never had the feature.
func (s *Server) registerBrowserRoutes() {
	s.mux.HandleFunc("OPTIONS /api/v1/browser/", s.handleBrowserPreflight)
	s.mux.HandleFunc("POST /api/v1/browser/status", s.requireExtension(s.handleBrowserStatus))
	s.mux.HandleFunc("POST /api/v1/browser/logins/match", s.requireExtension(s.handleBrowserMatch))
	s.mux.HandleFunc("POST /api/v1/browser/logins/fill", s.requireExtension(s.handleBrowserFill))
	s.mux.HandleFunc("POST /api/v1/browser/logins/save", s.requireExtension(s.handleBrowserSave))
}

// configureBrowser builds the extension surface's state from the server
// config. It leaves s.logins nil — and so registers no route — unless the
// section is enabled and this server has a loopback listener.
func (s *Server) configureBrowser(sc ServerConfig) error {
	if !sc.BrowserCfg.Enabled || !sc.WebCfg.Enabled {
		return nil
	}
	s.browserPath = sc.BrowserCfg.Path
	if s.browserPath == "" {
		s.browserPath = config.DefaultBrowserPath
	}
	s.browserOrigins = make(map[string]struct{}, len(sc.BrowserCfg.ExtensionOrigins))
	for _, o := range sc.BrowserCfg.ExtensionOrigins {
		// Normalised again rather than trusted: config load does this, but a
		// ServerConfig can be built by hand, and this set is the gate.
		origin, err := config.NormalizeExtensionOrigin(o)
		if err != nil {
			return fmt.Errorf("browser.extension_origins %q: %w", o, err)
		}
		s.browserOrigins[origin] = struct{}{}
	}
	if sc.Logins != nil {
		s.logins = sc.Logins
		return nil
	}
	if sc.Vault == nil {
		return nil
	}
	backend, err := logins.NewVaultBackend(sc.Vault, sc.VaultCfg.KVMount, sc.VaultCfg.UserPrefix, sc.Username, s.browserPath)
	if err != nil {
		// Not fatal, like a filesystem or a volume plugin that cannot be
		// built: the daemon still syncs and serves everything else, and the
		// extension is told the feature is off.
		slog.Error("browser extension logins disabled: the logins folder could not be bound", "error", err)
		return nil
	}
	s.logins = logins.New(backend, logins.WithReserved(s.loginReserved))
	return nil
}

// loginReserved reports whether a name in the logins folder is an enrolment's
// target. Such a secret is rewritten by its engine on its own schedule, so it
// is never offered, filled or saved over as a login. Asked per request rather
// than checked once at load, because enrolments are dynamic configuration: a
// remote document can add one while the daemon runs.
func (s *Server) loginReserved(name string) bool {
	_, managed := s.getEnrolments()[s.browserPath+"/"+name]
	return managed
}

// extensionAdmitted reports whether origin is one of the configured
// extension origins. The header is lower-cased — scheme and host are
// case-insensitive, config load stores them lower-cased, and a browser that
// writes its extension ID in capitals must still be admitted — and then
// matched whole: there is no pattern or prefix for a near-miss to slip
// through.
func (s *Server) extensionAdmitted(origin string) bool {
	_, ok := s.browserOrigins[strings.ToLower(origin)]
	return ok
}

// requireExtension gates a handler on the request's Origin and, for an
// admitted one, names that single origin in the CORS response headers.
func (s *Server) requireExtension(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if !s.extensionAdmitted(origin) {
			writeError(w, "this origin is not admitted to the browser extension API", http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		r.Body = http.MaxBytesReader(w, r.Body, browserBodyLimit)
		next(w, r)
	}
}

// handleBrowserPreflight answers the CORS preflight a browser sends ahead of
// a JSON POST. It grants exactly what the endpoints use, to exactly the
// admitted origin, and refuses everyone else outright.
func (s *Server) handleBrowserPreflight(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if !s.extensionAdmitted(origin) {
		writeError(w, "this origin is not admitted to the browser extension API", http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "POST")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Access-Control-Max-Age", "600")
	// Private Network Access: a browser asks before letting a public-context
	// caller reach a loopback address.
	if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
		h.Set("Access-Control-Allow-Private-Network", "true")
	}
	w.WriteHeader(http.StatusNoContent)
}

// browserAuthenticated reports whether the daemon holds a token it is
// prepared to use on a caller's behalf — the same test /api/v1/token applies
// before lending one.
func (s *Server) browserAuthenticated() bool {
	return s.vault != nil && s.vault.Token() != "" && !s.needsReauth()
}

// decodeBrowserBody reads a JSON object body into v. An empty body is an
// empty object, so status can be called with nothing.
func decodeBrowserBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, "request body too large", http.StatusRequestEntityTooLarge)
		} else {
			writeError(w, "request body is not the expected JSON object", http.StatusBadRequest)
		}
		return false
	}
	return true
}

// siteHost is the only part of an origin that reaches a log line.
func siteHost(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// writeBrowserError maps a logins error to a status. Messages are fixed
// strings: an error from the storage layer can name Vault paths, and nothing
// from it is echoed to the extension.
func (s *Server) writeBrowserError(w http.ResponseWriter, op, name, origin string, err error) {
	switch {
	case errors.Is(err, logins.ErrInvalid):
		writeError(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, logins.ErrOriginMismatch):
		slog.Warn("browser extension asked for a login on behalf of a site it does not belong to", "op", op, "login", name, "site", siteHost(origin))
		writeError(w, "that login belongs to a different site", http.StatusForbidden)
	case errors.Is(err, logins.ErrNotFound):
		writeError(w, "login not found", http.StatusNotFound)
	case errors.Is(err, logins.ErrConflict):
		writeError(w, "that login was changed by something else; reload and try again", http.StatusConflict)
	default:
		slog.Error("browser extension request failed", "op", op, "login", name, "site", siteHost(origin), "error", err)
		writeError(w, "dotvault could not complete the request; see the daemon log", http.StatusBadGateway)
	}
}

// requireBrowserAuth answers 401 when the daemon has no usable token, so the
// extension can say "sign in to dotvault" rather than report a failure.
func (s *Server) requireBrowserAuth(w http.ResponseWriter) bool {
	if s.browserAuthenticated() && s.logins != nil {
		return true
	}
	writeError(w, "dotvault is not signed in to Vault", http.StatusUnauthorized)
	return false
}

func (s *Server) handleBrowserStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"authenticated": s.browserAuthenticated(),
		"path":          s.browserPath,
		"version":       s.version,
	})
}

func (s *Server) handleBrowserMatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Origin string `json:"origin"`
	}
	if !decodeBrowserBody(w, r, &req) || !s.requireBrowserAuth(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), browserTimeout)
	defer cancel()
	found, err := s.logins.Match(ctx, req.Origin)
	if err != nil {
		s.writeBrowserError(w, "match", "", req.Origin, err)
		return
	}
	writeJSON(w, map[string]any{"logins": found})
}

func (s *Server) handleBrowserFill(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Origin string `json:"origin"`
	}
	if !decodeBrowserBody(w, r, &req) || !s.requireBrowserAuth(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), browserTimeout)
	defer cancel()
	username, password, err := s.logins.Fill(ctx, req.Name, req.Origin)
	if err != nil {
		s.writeBrowserError(w, "fill", req.Name, req.Origin, err)
		return
	}
	// The same record a reveal in the web UI leaves: which secret, for
	// where, and nothing of what it held.
	slog.Info("login filled via browser extension", "login", req.Name, "site", siteHost(req.Origin))
	writeJSON(w, map[string]any{"username": username, "password": password})
}

func (s *Server) handleBrowserSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Origin   string `json:"origin"`
		Username string `json:"username"`
		Password string `json:"password"`
		Name     string `json:"name"`
	}
	if !decodeBrowserBody(w, r, &req) || !s.requireBrowserAuth(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), browserTimeout)
	defer cancel()
	name, err := s.logins.Save(ctx, logins.SaveRequest{
		Origin:   req.Origin,
		Username: req.Username,
		Password: req.Password,
		Name:     req.Name,
	})
	if err != nil {
		s.writeBrowserError(w, "save", req.Name, req.Origin, err)
		return
	}
	slog.Info("login saved via browser extension", "login", name, "site", siteHost(req.Origin))
	writeJSON(w, map[string]any{"name": name})
}
