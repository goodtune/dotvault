package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// chromeManifest is the part of extensions/chrome/manifest.json these tests
// pin.
type chromeManifest struct {
	Key             string   `json:"key"`
	Permissions     []string `json:"permissions"`
	HostPermissions []string `json:"host_permissions"`
	ContentScripts  []any    `json:"content_scripts"`
	WebAccessible   []any    `json:"web_accessible_resources"`
	External        any      `json:"externally_connectable"`
}

func readChromeManifest(t *testing.T) chromeManifest {
	t.Helper()
	raw, err := os.ReadFile("../../extensions/chrome/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m chromeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// chromeExtensionID derives the ID Chrome gives an extension from the public
// key in its manifest: the first 16 bytes of the key's SHA-256, written in
// hex with a–p standing for 0–f.
func chromeExtensionID(t *testing.T, key string) string {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("manifest key is not base64: %v", err)
	}
	sum := sha256.Sum256(der)
	var b strings.Builder
	for _, c := range sum[:16] {
		b.WriteByte('a' + c>>4)
		b.WriteByte('a' + c&0x0f)
	}
	return b.String()
}

// The unpacked extension's ID is fixed by the key in its manifest, and that
// ID is written down wherever an operator copies it from. Nothing at run time
// compares them: a divergence shows up only as "dotvault has not admitted
// this extension" on somebody's machine.
func TestChromeExtensionIDIsTheOneDocumented(t *testing.T) {
	origin := "chrome-extension://" + chromeExtensionID(t, readChromeManifest(t).Key)
	for _, path := range []string{
		"../../config.dev.yaml",
		"../../extensions/README.md",
		"../../docs/guide/browser-extension.md",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if !strings.Contains(string(raw), origin) {
			t.Errorf("%s does not mention %s, the origin the manifest's key produces", path, origin)
		}
	}
}

// The extension's reach is its manifest. It may talk to this machine's
// loopback addresses and to the tab the user invokes it on, and nothing
// else: no standing access to every site, no content scripts, no pages a
// website can load or message. A change here is a change to what the
// extension can touch and should be made on purpose.
func TestChromeExtensionPermissionsStayNarrow(t *testing.T) {
	m := readChromeManifest(t)
	sort.Strings(m.Permissions)
	if got, want := strings.Join(m.Permissions, ","), "activeTab,scripting,storage"; got != want {
		t.Errorf("permissions = %s, want %s", got, want)
	}
	sort.Strings(m.HostPermissions)
	if got, want := strings.Join(m.HostPermissions, ","), "http://127.0.0.1/*,http://[::1]/*,http://localhost/*"; got != want {
		t.Errorf("host_permissions = %s, want %s", got, want)
	}
	if len(m.ContentScripts) != 0 || len(m.WebAccessible) != 0 || m.External != nil {
		t.Error("the manifest declares content scripts, web-accessible resources or external connectivity")
	}
}
