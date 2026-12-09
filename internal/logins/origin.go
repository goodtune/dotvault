// Package logins keeps website logins in one folder of the user's own key
// space and answers the three questions a browser extension asks about them:
// which logins belong to this site, what are the credentials for this one,
// and please remember this one.
//
// A login is an ordinary KVv2 secret with username and password fields. The
// site it belongs to is not a field: it is KVv2 custom_metadata on the secret
// (MetaURL), so the association travels with the secret across machines and
// can be read without revealing the secret's data.
package logins

import (
	"fmt"
	"net/url"
	"strings"
)

// NormalizeOrigin reduces a page URL or origin to the form logins are matched
// on: scheme://host, plus the port only when it is not the scheme's default.
// Host and scheme are lower-cased.
//
// Only http and https are accepted. Everything a browser can show that is
// not a website — file:, about:, chrome:, another extension's page — has no
// origin a login could meaningfully belong to.
func NormalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%w: not a URL", ErrInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: only http and https sites can have logins", ErrInvalid)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || u.User != nil {
		return "", fmt.Errorf("%w: not a site origin", ErrInvalid)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 literal
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

// SiteName derives the default secret name for a login on origin: the host,
// with anything outside [a-z0-9.-] replaced by '-', and a non-default port
// appended as -<port>. origin must already be normalised.
//
// The scheme is deliberately not part of the name. It is part of the match
// (MetaURL), which is what decides where a login may be filled; the name is
// only what a person sees in a listing.
func SiteName(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return "site"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(u.Hostname()) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), ".-")
	if name == "" {
		name = "site"
	}
	if p := u.Port(); p != "" {
		name += "-" + p
	}
	return name
}
