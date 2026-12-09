package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goodtune/dotvault/internal/config"
	"github.com/goodtune/dotvault/internal/logins"
)

const (
	admittedExt = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	otherExt    = "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba"
)

// fakeLogins is a loginService that records what it was asked and answers
// from fixed fields.
type fakeLogins struct {
	matchOrigin string
	fillName    string
	saved       logins.SaveRequest
	err         error
}

func (f *fakeLogins) Match(_ context.Context, origin string) ([]logins.Login, error) {
	f.matchOrigin = origin
	return []logins.Login{{Name: "example.com", Username: "alice"}}, f.err
}

func (f *fakeLogins) Fill(_ context.Context, name, origin string) (string, string, error) {
	f.fillName = name
	if f.err != nil {
		return "", "", f.err
	}
	return "alice", "hunter2", nil
}

func (f *fakeLogins) Save(_ context.Context, req logins.SaveRequest) (string, error) {
	f.saved = req
	return "example.com", f.err
}

func browserServer(t *testing.T) (*Server, *fakeLogins) {
	t.Helper()
	s := testServerWithVault(t, http.NotFoundHandler())
	f := &fakeLogins{}
	s.logins = f
	s.browserPath = "logins"
	s.browserOrigins = map[string]struct{}{admittedExt: {}}
	s.registerBrowserRoutes()
	return s, f
}

func browserDo(s *Server, method, path, origin, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:9000"
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.middleware(s.mux).ServeHTTP(w, r)
	return w
}

// The gate: only an exactly-listed extension origin gets in. Everything a
// website, another extension, a sandboxed frame or a plain local process can
// send is refused before any handler runs.
func TestBrowserOriginGate(t *testing.T) {
	paths := []string{
		"/api/v1/browser/status",
		"/api/v1/browser/logins/match",
		"/api/v1/browser/logins/fill",
		"/api/v1/browser/logins/save",
	}
	for _, origin := range []string{
		"",
		"null",
		"https://example.com",
		"http://127.0.0.1:9000", // the daemon's own UI origin is not an extension
		otherExt,
		admittedExt + "/",
		admittedExt + ".evil.example",
		"moz-extension://abcdefghijklmnopabcdefghijklmnop",
	} {
		for _, p := range paths {
			s, f := browserServer(t)
			w := browserDo(s, http.MethodPost, p, origin, `{"origin":"https://example.com","name":"example.com","username":"a","password":"b"}`)
			if w.Code != http.StatusForbidden {
				t.Errorf("Origin %q on %s: status %d, want 403", origin, p, w.Code)
			}
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("Origin %q on %s: Access-Control-Allow-Origin = %q, want none", origin, p, got)
			}
			if f.matchOrigin != "" || f.fillName != "" || f.saved.Origin != "" {
				t.Errorf("Origin %q on %s reached the login service", origin, p)
			}
			if strings.Contains(w.Body.String(), "hunter2") {
				t.Errorf("Origin %q on %s was given a password", origin, p)
			}
		}
	}
}

func TestBrowserAdmittedOrigin(t *testing.T) {
	s, f := browserServer(t)

	w := browserDo(s, http.MethodPost, "/api/v1/browser/status", admittedExt, "")
	var status struct {
		Authenticated bool   `json:"authenticated"`
		Path          string `json:"path"`
	}
	json.Unmarshal(w.Body.Bytes(), &status)
	if w.Code != 200 || !status.Authenticated || status.Path != "logins" {
		t.Errorf("status: %d %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != admittedExt {
		t.Errorf("Access-Control-Allow-Origin = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}

	w = browserDo(s, http.MethodPost, "/api/v1/browser/logins/match", admittedExt, `{"origin":"https://example.com"}`)
	if w.Code != 200 || f.matchOrigin != "https://example.com" {
		t.Errorf("match: %d %s", w.Code, w.Body)
	}
	// A listing identifies logins; it never carries what they protect.
	if strings.Contains(w.Body.String(), "password") {
		t.Errorf("match response mentions a password: %s", w.Body)
	}

	w = browserDo(s, http.MethodPost, "/api/v1/browser/logins/fill", admittedExt, `{"origin":"https://example.com","name":"example.com"}`)
	var fill struct{ Username, Password string }
	json.Unmarshal(w.Body.Bytes(), &fill)
	if w.Code != 200 || fill.Username != "alice" || fill.Password != "hunter2" {
		t.Errorf("fill: %d %s", w.Code, w.Body)
	}

	w = browserDo(s, http.MethodPost, "/api/v1/browser/logins/save", admittedExt, `{"origin":"https://example.com","username":"bob","password":"pw"}`)
	if w.Code != 200 || f.saved.Username != "bob" || f.saved.Password != "pw" || !strings.Contains(w.Body.String(), `"name":"example.com"`) {
		t.Errorf("save: %d %s %+v", w.Code, w.Body, f.saved)
	}
}

// Scheme and host are case-insensitive; a browser that capitalises its
// extension ID is the same extension.
func TestBrowserOriginGateIgnoresCase(t *testing.T) {
	s, _ := browserServer(t)
	if w := browserDo(s, http.MethodPost, "/api/v1/browser/status", strings.ToUpper(admittedExt), ""); w.Code != http.StatusOK {
		t.Errorf("upper-cased origin: status %d, want 200", w.Code)
	}
}

// A name in the logins folder that an enrolment writes is not a login.
func TestBrowserLoginReservedFollowsEnrolments(t *testing.T) {
	s, _ := browserServer(t)
	if s.loginReserved("prod") {
		t.Error("reserved with no enrolments configured")
	}
	s.enrolments = map[string]config.Enrolment{"logins/prod": {Engine: "ssh"}, "gh": {Engine: "github"}}
	if !s.loginReserved("prod") || s.loginReserved("gh") || s.loginReserved("other") {
		t.Error("loginReserved does not follow the configured enrolment keys")
	}
}

func TestBrowserPreflight(t *testing.T) {
	s, _ := browserServer(t)
	r := httptest.NewRequest(http.MethodOptions, "/api/v1/browser/logins/fill", nil)
	r.Host = "127.0.0.1:9000"
	r.Header.Set("Origin", admittedExt)
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Private-Network", "true")
	w := httptest.NewRecorder()
	s.middleware(s.mux).ServeHTTP(w, r)
	h := w.Header()
	if w.Code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != admittedExt ||
		h.Get("Access-Control-Allow-Methods") != "POST" || h.Get("Access-Control-Allow-Private-Network") != "true" {
		t.Errorf("preflight: %d %v", w.Code, h)
	}

	if w := browserDo(s, http.MethodOptions, "/api/v1/browser/logins/fill", "https://example.com", ""); w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight from a website: %d %v", w.Code, w.Header())
	}
}

func TestBrowserErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{logins.ErrInvalid, http.StatusBadRequest},
		{logins.ErrOriginMismatch, http.StatusForbidden},
		{logins.ErrNotFound, http.StatusNotFound},
		{logins.ErrConflict, http.StatusConflict},
		{context.DeadlineExceeded, http.StatusBadGateway},
	} {
		s, f := browserServer(t)
		f.err = tc.err
		for _, p := range []string{"fill", "save", "match"} {
			w := browserDo(s, http.MethodPost, "/api/v1/browser/logins/"+p, admittedExt, `{"origin":"https://example.com"}`)
			if w.Code != tc.want {
				t.Errorf("%s with %v: status %d, want %d", p, tc.err, w.Code, tc.want)
			}
		}
	}
}

// A storage error can name Vault paths; none of it may reach the extension.
func TestBrowserDoesNotEchoStorageErrors(t *testing.T) {
	s, f := browserServer(t)
	f.err = &pathError{"read kv secret/users/testuser/logins/example.com: permission denied"}
	w := browserDo(s, http.MethodPost, "/api/v1/browser/logins/fill", admittedExt, `{"origin":"https://example.com","name":"example.com"}`)
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "users/testuser") {
		t.Errorf("fill: %d %s", w.Code, w.Body)
	}
}

type pathError struct{ msg string }

func (e *pathError) Error() string { return e.msg }

func TestBrowserUnauthenticated(t *testing.T) {
	s, f := browserServer(t)
	s.vault.SetToken("")

	w := browserDo(s, http.MethodPost, "/api/v1/browser/status", admittedExt, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"authenticated":false`) {
		t.Errorf("status while signed out: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"match", "fill", "save"} {
		w := browserDo(s, http.MethodPost, "/api/v1/browser/logins/"+p, admittedExt, `{"origin":"https://example.com"}`)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s while signed out: %d, want 401", p, w.Code)
		}
	}
	if f.matchOrigin != "" || f.fillName != "" || f.saved.Origin != "" {
		t.Error("the login service was consulted while signed out")
	}
}

func TestBrowserRejectsBadBodies(t *testing.T) {
	s, _ := browserServer(t)
	for body, want := range map[string]int{
		`not json`:                 http.StatusBadRequest,
		`{"origin":1}`:             http.StatusBadRequest,
		`{"origin":"x","token":1}`: http.StatusBadRequest, // unknown field
		`{"origin":"https://example.com","name":"` + strings.Repeat("a", browserBodyLimit) + `"}`: http.StatusRequestEntityTooLarge,
	} {
		if w := browserDo(s, http.MethodPost, "/api/v1/browser/logins/fill", admittedExt, body); w.Code != want {
			t.Errorf("body %.30q: status %d, want %d", body, w.Code, want)
		}
	}
	// Reads are POSTs on purpose; a GET is not an alternative spelling.
	if w := browserDo(s, http.MethodGet, "/api/v1/browser/status", admittedExt, ""); w.Code == http.StatusOK {
		t.Errorf("GET status answered %d", w.Code)
	}
}

// The routes exist only for a daemon that opted in and has a listener a
// browser can reach.
func TestBrowserRoutesRegisteredOnlyWhenEnabled(t *testing.T) {
	base := func() ServerConfig {
		return ServerConfig{
			WebCfg:   config.WebConfig{Enabled: true, Listen: "127.0.0.1:0"},
			VaultCfg: config.VaultConfig{Address: "http://127.0.0.1:1", KVMount: "kv", UserPrefix: "users/"},
			Username: "testuser",
			Logins:   &fakeLogins{},
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ServerConfig)
		want   int
	}{
		{"enabled", func(sc *ServerConfig) {
			sc.BrowserCfg = config.BrowserConfig{Enabled: true, ExtensionOrigins: []string{admittedExt}}
		}, http.StatusOK},
		{"disabled", func(sc *ServerConfig) {
			sc.BrowserCfg = config.BrowserConfig{ExtensionOrigins: []string{admittedExt}}
		}, http.StatusNotFound},
		{"socket-only daemon", func(sc *ServerConfig) {
			sc.WebCfg.Enabled = false
			sc.APISocketPath = "/tmp/unused.sock"
			sc.BrowserCfg = config.BrowserConfig{Enabled: true, ExtensionOrigins: []string{admittedExt}}
		}, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := base()
			tc.mutate(&sc)
			s, err := NewServer(sc)
			if err != nil {
				t.Fatal(err)
			}
			w := browserDo(s, http.MethodPost, "/api/v1/browser/status", admittedExt, "")
			if w.Code != tc.want {
				t.Errorf("status %d, want %d (%s)", w.Code, tc.want, w.Body)
			}
		})
	}

	sc := base()
	sc.BrowserCfg = config.BrowserConfig{Enabled: true, ExtensionOrigins: []string{"https://example.com"}}
	if _, err := NewServer(sc); err == nil {
		t.Error("a web origin in the allowlist must fail construction")
	}
}
