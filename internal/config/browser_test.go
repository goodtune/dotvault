package config

import (
	"strings"
	"testing"
)

const testExtensionOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"

func browserBaseConfig() *Config {
	cfg := clientCertBaseConfig()
	cfg.Web.Enabled = true
	cfg.Web.Listen = "127.0.0.1:9000"
	return cfg
}

func TestNormalizeExtensionOrigin(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{testExtensionOrigin, testExtensionOrigin},
		{"  " + testExtensionOrigin + "/ ", testExtensionOrigin},
		{"Chrome-Extension://ABCdef", "chrome-extension://abcdef"},
		{"moz-extension://0a1b2c3d-0000-4000-8000-000000000000", "moz-extension://0a1b2c3d-0000-4000-8000-000000000000"},
		{"safari-web-extension://0A1B2C3D-0000-4000-8000-000000000000", "safari-web-extension://0a1b2c3d-0000-4000-8000-000000000000"},
	} {
		got, err := NormalizeExtensionOrigin(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeExtensionOrigin(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

// A web origin must never be admissible: this list hands out secrets, and a
// website is whatever its server and every script it loads say it is.
func TestNormalizeExtensionOriginRefusals(t *testing.T) {
	for _, in := range []string{
		"",
		"*",
		"null",
		"https://example.com",
		"http://127.0.0.1:9000",
		"chrome-extension://",
		"chrome-extension://abc/popup.html",
		"chrome-extension://abc?x=1",
		"chrome-extension://abc#frag",
		"chrome-extension://user@abc",
		"chrome-extension://abc:8080",
		"abcdefghijklmnopabcdefghijklmnop",
	} {
		if got, err := NormalizeExtensionOrigin(in); err == nil {
			t.Errorf("NormalizeExtensionOrigin(%q) = %q, want an error", in, got)
		}
	}
}

func TestBrowserValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"disabled and empty", func(c *Config) {}, ""},
		{"enabled", func(c *Config) {
			c.Browser = BrowserConfig{Enabled: true, ExtensionOrigins: []string{testExtensionOrigin}}
		}, ""},
		{"enabled without web", func(c *Config) {
			c.Web.Enabled = false
			c.Browser = BrowserConfig{Enabled: true, ExtensionOrigins: []string{testExtensionOrigin}}
		}, "browser.enabled requires web.enabled"},
		{"enabled without origins", func(c *Config) {
			c.Browser = BrowserConfig{Enabled: true}
		}, "at least one browser.extension_origins"},
		{"bad origin while disabled", func(c *Config) {
			c.Browser = BrowserConfig{ExtensionOrigins: []string{"https://example.com"}}
		}, "browser.extension_origins[0]"},
		{"duplicate origin after normalising", func(c *Config) {
			c.Browser = BrowserConfig{ExtensionOrigins: []string{testExtensionOrigin, testExtensionOrigin + "/"}}
		}, "duplicates entry 0"},
		{"nested path", func(c *Config) {
			c.Browser = BrowserConfig{Path: "web/logins"}
		}, "browser.path"},
		{"root path", func(c *Config) {
			c.Browser = BrowserConfig{Path: "/"}
		}, "browser.path"},
		{"path is an enrolment key", func(c *Config) {
			c.Enrolments = map[string]Enrolment{"logins": {Engine: "ssh"}}
			c.Browser = BrowserConfig{Enabled: true, ExtensionOrigins: []string{testExtensionOrigin}}
		}, `used by enrolment "logins"`},
		{"path is an enrolment group", func(c *Config) {
			c.Enrolments = map[string]Enrolment{"sites/prod": {Engine: "ssh"}}
			c.Browser = BrowserConfig{Enabled: true, Path: "sites", ExtensionOrigins: []string{testExtensionOrigin}}
		}, `used by enrolment "sites/prod"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := browserBaseConfig()
			tc.mutate(cfg)
			err := cfg.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Validate() = %v, want nil", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("Validate() = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestBrowserPathDefaultAndCanonical(t *testing.T) {
	cfg := browserBaseConfig()
	if got := cfg.BrowserPath(); got != "logins" {
		t.Errorf("BrowserPath() = %q, want the default", got)
	}
	cfg.Browser = BrowserConfig{Path: "sites/", ExtensionOrigins: []string{"Chrome-Extension://ABC/"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.BrowserPath() != "sites" || cfg.Browser.ExtensionOrigins[0] != "chrome-extension://abc" {
		t.Errorf("not canonicalised in place: %+v", cfg.Browser)
	}
}

// A remote document must not be able to admit an extension to this machine's
// secrets.
func TestBrowserRefusedInRemoteDocument(t *testing.T) {
	_, err := ParsePartial([]byte("browser:\n  enabled: true\n"))
	if err == nil || !strings.Contains(err.Error(), "browser") {
		t.Fatalf("ParsePartial() = %v, want a refusal naming browser", err)
	}
}
