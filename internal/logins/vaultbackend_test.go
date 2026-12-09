package logins

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/goodtune/dotvault/internal/vault"
)

// fakeKV is the slice of Vault's KVv2 HTTP API the backend uses, recording
// every path it was asked for so a test can assert nothing strayed outside
// the user's logins folder.
type fakeKV struct {
	mu      sync.Mutex
	data    map[string]map[string]any
	version map[string]int
	meta    map[string]map[string]any
	paths   []string
}

func (f *fakeKV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	notFound := func() {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"errors": []string{}})
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/v1/kv/data/"):
		key := strings.TrimPrefix(r.URL.Path, "/v1/kv/data/")
		if r.Method == http.MethodGet {
			d, ok := f.data[key]
			if !ok {
				notFound()
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"data": d, "metadata": map[string]any{"version": f.version[key], "custom_metadata": f.meta[key]},
			}})
			return
		}
		var body struct {
			Data    map[string]any `json:"data"`
			Options struct {
				CAS *int `json:"cas"`
			} `json:"options"`
		}
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &body)
		if body.Options.CAS != nil && *body.Options.CAS != f.version[key] {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{"check-and-set parameter did not match the current version"}})
			return
		}
		f.data[key] = body.Data
		f.version[key]++
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": f.version[key]}})
	case strings.HasPrefix(r.URL.Path, "/v1/kv/metadata/"):
		key := strings.TrimPrefix(r.URL.Path, "/v1/kv/metadata/")
		switch {
		case r.URL.Query().Get("list") == "true" || r.Method == "LIST":
			// The Vault client trims the trailing slash from a LIST path.
			key = strings.TrimSuffix(key, "/") + "/"
			var keys []string
			for k := range f.data {
				if rest, ok := strings.CutPrefix(k, key); ok {
					if i := strings.Index(rest, "/"); i >= 0 {
						rest = rest[:i+1]
					}
					keys = append(keys, rest)
				}
			}
			sort.Strings(keys)
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
		case r.Method == http.MethodGet:
			if _, ok := f.data[key]; !ok {
				notFound()
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"current_version": f.version[key], "custom_metadata": f.meta[key],
			}})
		case r.Method == http.MethodPatch:
			var body struct {
				Custom map[string]any `json:"custom_metadata"`
			}
			raw, _ := io.ReadAll(r.Body)
			json.Unmarshal(raw, &body)
			if f.meta[key] == nil {
				f.meta[key] = map[string]any{}
			}
			for k, v := range body.Custom {
				f.meta[key][k] = v
			}
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		notFound()
	}
}

func vaultService(t *testing.T) (*Service, *fakeKV) {
	t.Helper()
	f := &fakeKV{data: map[string]map[string]any{}, version: map[string]int{}, meta: map[string]map[string]any{}}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	c, err := vault.NewClient(vault.Config{Address: ts.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewVaultBackend(c, "kv", "users/", "me", "logins")
	if err != nil {
		t.Fatal(err)
	}
	return New(b), f
}

// The whole path, over the real Vault client: save, list, fill, update — and
// every request it made stayed inside users/me/logins/.
func TestVaultBackendEndToEnd(t *testing.T) {
	s, f := vaultService(t)
	// Things the backend must never touch or offer.
	f.data["users/me/gh"] = map[string]any{"oauth_token": "ghp"}
	f.data["users/other/logins/example.com"] = map[string]any{"username": "mallory", "password": "x"}
	f.meta["users/other/logins/example.com"] = map[string]any{MetaURL: "https://example.com"}
	f.data["users/me/logins/nested/deep"] = map[string]any{"username": "n", "password": "x"}
	for k := range f.data {
		f.version[k] = 1
	}

	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw1"})
	if err != nil || name != "example.com" {
		t.Fatalf("Save = %q, %v", name, err)
	}
	if got := f.meta["users/me/logins/example.com"][MetaURL]; got != "https://example.com" {
		t.Errorf("site stored as %v", got)
	}

	got, err := s.Match(ctx, "https://example.com")
	if err != nil || len(got) != 1 || got[0] != (Login{"example.com", "alice"}) {
		t.Fatalf("Match = %v, %v; paths %v", got, err, f.paths)
	}
	u, p, err := s.Fill(ctx, "example.com", "https://example.com")
	if err != nil || u != "alice" || p != "pw1" {
		t.Fatalf("Fill = %q, %q, %v", u, p, err)
	}
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2"}); err != nil {
		t.Fatal(err)
	}
	if f.data["users/me/logins/example.com"]["password"] != "pw2" || f.version["users/me/logins/example.com"] != 3 {
		t.Errorf("update did not land as version 3 (created, marker removed, updated): %v", f.data["users/me/logins/example.com"])
	}

	for _, p := range f.paths {
		if p == "/v1/kv/metadata/users/me/logins" { // the folder listing
			continue
		}
		if !strings.HasPrefix(p, "/v1/kv/data/users/me/logins/") && !strings.HasPrefix(p, "/v1/kv/metadata/users/me/logins/") {
			t.Errorf("request outside the logins folder: %s", p)
		}
	}
}

func TestVaultBackendMapsCASRefusalToConflict(t *testing.T) {
	s, f := vaultService(t)
	f.data["users/me/logins/example.com"] = map[string]any{"username": "alice", "password": "pw1"}
	f.version["users/me/logins/example.com"] = 3
	err := s.b.WriteCAS(ctx, "example.com", map[string]any{"username": "alice", "password": "x"}, 2)
	if !errors.Is(err, ErrConflict) || !errors.Is(err, vault.ErrCASMismatch) {
		t.Errorf("WriteCAS = %v, want ErrConflict wrapping vault.ErrCASMismatch", err)
	}
}

func TestNewVaultBackendRefusesBadBinding(t *testing.T) {
	c, _ := vault.NewClient(vault.Config{Address: "http://127.0.0.1:1"})
	for _, tc := range []struct{ user, folder string }{
		{"../other", "logins"},
		{"me", ""},
		{"me", "a/b"},
		{"me", ".."},
	} {
		if _, err := NewVaultBackend(c, "kv", "users/", tc.user, tc.folder); err == nil {
			t.Errorf("NewVaultBackend(user=%q, folder=%q) succeeded", tc.user, tc.folder)
		}
	}
}

// The backend is the last point before a path leaves the process, so it
// refuses a name that is not one segment even though the Service checks too.
func TestVaultBackendRefusesNamesThatAreNotOneSegment(t *testing.T) {
	s, f := vaultService(t)
	for _, name := range []string{"../gh", "a/b", "", "..", `a\b`} {
		if _, err := s.b.Read(ctx, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("Read(%q) = %v, want ErrInvalid", name, err)
		}
		if err := s.b.WriteCAS(ctx, name, map[string]any{"x": "y"}, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("WriteCAS(%q) = %v, want ErrInvalid", name, err)
		}
		if err := s.b.SetMeta(ctx, name, map[string]string{MetaURL: "https://example.com"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetMeta(%q) = %v, want ErrInvalid", name, err)
		}
	}
	if len(f.paths) != 0 {
		t.Errorf("a refused name reached Vault: %v", f.paths)
	}
}
