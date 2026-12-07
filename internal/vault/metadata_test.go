package vault

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func metadataServer(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	c, err := NewClient(Config{Address: ts.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.SetToken("t")
	return c
}

func TestReadKVv2CustomMetadata(t *testing.T) {
	c := metadataServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/kv/metadata/users/me/logins/example.com" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"current_version": 3,
			"custom_metadata": map[string]any{"dotvault.url": "https://example.com"},
		}})
	})
	meta, found, err := c.ReadKVv2CustomMetadata(context.Background(), "kv", "users/me/logins/example.com")
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if got := meta["dotvault.url"]; got != "https://example.com" {
		t.Errorf("dotvault.url = %q", got)
	}
}

// A secret with no custom metadata is found and empty, which is a different
// answer from a secret that is not there.
func TestReadKVv2CustomMetadataAbsentAndEmpty(t *testing.T) {
	c := metadataServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/kv/metadata/gone" {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]any{"errors": []string{}})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"current_version": 1, "custom_metadata": nil}})
	})
	if _, found, err := c.ReadKVv2CustomMetadata(context.Background(), "kv", "gone"); err != nil || found {
		t.Errorf("absent: found=%v err=%v", found, err)
	}
	meta, found, err := c.ReadKVv2CustomMetadata(context.Background(), "kv", "bare")
	if err != nil || !found || len(meta) != 0 {
		t.Errorf("empty: meta=%v found=%v err=%v", meta, found, err)
	}
}

func TestPatchKVv2CustomMetadata(t *testing.T) {
	var body map[string]any
	var method, ctype string
	c := metadataServer(t, func(w http.ResponseWriter, r *http.Request) {
		method, ctype = r.Method, r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &body)
		w.WriteHeader(http.StatusNoContent)
	})
	err := c.PatchKVv2CustomMetadata(context.Background(), "kv", "p", map[string]string{"dotvault.url": "https://example.com"})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if method != http.MethodPatch || ctype != "application/merge-patch+json" {
		t.Errorf("method=%s content-type=%s", method, ctype)
	}
	cm, _ := body["custom_metadata"].(map[string]any)
	if cm["dotvault.url"] != "https://example.com" {
		t.Errorf("body = %v", body)
	}
	if _, present := body["max_versions"]; present {
		t.Errorf("patch must not send settings it was not asked to change: %v", body)
	}
}
