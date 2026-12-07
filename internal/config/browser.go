package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/goodtune/dotvault/internal/kvpath"
)

// DefaultBrowserPath is the folder of the user's key space that holds website
// logins when browser.path is unset.
const DefaultBrowserPath = "logins"

// BrowserConfig admits browser extensions to the daemon's login endpoints
// (/api/v1/browser/), which let an extension list, fill and save website
// logins kept in one folder of the user's own key space.
//
// The section exists rather than a line under web because what it grants is
// different in kind. Everything else the loopback listener serves is reached
// either by a page the daemon itself rendered or by a local process; this
// admits a *foreign origin* — code running in the browser that the daemon did
// not serve — and hands it secrets. That is safe only for the specific
// extensions an administrator names, so the allowlist is the heart of the
// section and an enabled section without one is refused.
type BrowserConfig struct {
	Enabled bool `yaml:"enabled"`

	// Path is the folder, relative to the user's key space root, whose
	// secrets are website logins. A single path segment, for the same reason
	// a web.editable_paths entry is: the key space is one folder deep.
	// Empty means DefaultBrowserPath.
	Path string `yaml:"path,omitempty"`

	// ExtensionOrigins lists the extension origins admitted, exactly as a
	// browser sends them in the Origin header: chrome-extension://<id>,
	// moz-extension://<uuid>, safari-web-extension://<uuid>. A web page
	// cannot forge these schemes, which is what makes the header a usable
	// control here.
	//
	// No omitempty: an enabled section always shows its allowlist in an
	// export, empty or not, so "nothing is admitted" is visible rather than
	// implied by an absent key.
	ExtensionOrigins []string `yaml:"extension_origins"`
}

// BrowserPath is the logins folder in force: browser.path, else the default.
func (c *Config) BrowserPath() string {
	if c.Browser.Path != "" {
		return c.Browser.Path
	}
	return DefaultBrowserPath
}

// extensionSchemes are the URL schemes browsers give extension origins.
var extensionSchemes = map[string]bool{
	"chrome-extension":     true,
	"moz-extension":        true,
	"safari-web-extension": true,
}

// NormalizeExtensionOrigin validates one browser.extension_origins entry and
// returns it in the form a browser sends: lower-cased scheme and host, no
// path, no trailing slash.
//
// Only extension schemes are accepted. An http or https origin here would
// admit a website to the login endpoints, and "any site the administrator
// trusts" is not a thing this section can safely mean — a web origin is
// whatever its server and every script it loads say it is.
func NormalizeExtensionOrigin(s string) (string, error) {
	raw := strings.TrimSpace(s)
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("not a valid origin")
	}
	scheme := strings.ToLower(u.Scheme)
	if !extensionSchemes[scheme] {
		return "", fmt.Errorf("scheme must be chrome-extension, moz-extension or safari-web-extension")
	}
	if u.Host == "" || u.User != nil || u.Port() != "" {
		return "", fmt.Errorf("must name an extension ID, as in chrome-extension://<id>")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("must be an origin only, with nothing after the extension ID")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

// validateBrowser checks the browser section. The shape of path and the
// origins is checked whether or not the section is enabled, matching the
// api/fuse/docker convention; what only an enabled section needs is checked
// only then.
func (c *Config) validateBrowser() error {
	if c.Browser.Path != "" {
		clean, err := kvpath.CleanEditableRoot(c.Browser.Path)
		if err != nil {
			return fmt.Errorf("browser.path %q: %w; it names a single folder of your key space, such as %q", c.Browser.Path, err, DefaultBrowserPath)
		}
		c.Browser.Path = clean
	}

	seen := make(map[string]int, len(c.Browser.ExtensionOrigins))
	for i, raw := range c.Browser.ExtensionOrigins {
		origin, err := NormalizeExtensionOrigin(raw)
		if err != nil {
			return fmt.Errorf("browser.extension_origins[%d] %q: %w", i, raw, err)
		}
		if first, dup := seen[origin]; dup {
			return fmt.Errorf("browser.extension_origins[%d] %q: duplicates entry %d", i, raw, first)
		}
		seen[origin] = i
		c.Browser.ExtensionOrigins[i] = origin
	}

	if !c.Browser.Enabled {
		return nil
	}
	if !c.Web.Enabled {
		return fmt.Errorf("browser.enabled requires web.enabled: a browser extension reaches the daemon over its loopback listener")
	}
	if len(c.Browser.ExtensionOrigins) == 0 {
		return fmt.Errorf("browser.enabled requires at least one browser.extension_origins entry: with none, no extension could be admitted")
	}
	// The logins folder must not be somewhere dotvault writes for itself: a
	// saved login would land beside, or on top of, an enrolment credential
	// that the next refresh overwrites.
	folder := c.BrowserPath()
	for key := range c.Enrolments {
		group, _, grouped := strings.Cut(key, "/")
		if key == folder || (grouped && group == folder) {
			return fmt.Errorf("browser.path %q is used by enrolment %q; choose a folder no enrolment writes to", folder, key)
		}
	}
	return nil
}
