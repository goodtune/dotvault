package logins

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/goodtune/dotvault/internal/kvpath"
)

const (
	// MetaURL is the custom_metadata key holding the site origin a login
	// belongs to, in NormalizeOrigin's form.
	MetaURL = "dotvault.url"

	// FieldUsername and FieldPassword are the two data fields of a login.
	// Any other field on the secret is left exactly as it was.
	FieldUsername = "username"
	FieldPassword = "password"

	// indexTTL bounds how stale the name → site index may be. It is also how
	// long a login saved on another machine takes to be offered here.
	indexTTL = 30 * time.Second

	// maxSiteLogins caps how many logins one site can be given by name
	// suffix (example.com, example.com-2 … example.com-9).
	maxSiteLogins = 9

	// maxCredential bounds a username or a password. Generous for any real
	// credential and small enough that a confused caller cannot make a login
	// secret into bulk storage.
	maxCredential = 4096

	// metaConcurrency bounds the metadata reads one index build runs at once.
	metaConcurrency = 8
)

var (
	// ErrInvalid reports a request that could never succeed as written: a
	// URL that is not a site, an empty username, a malformed name.
	ErrInvalid = errors.New("invalid login request")

	// ErrNotFound reports a login that does not exist, or exists without the
	// fields a login needs.
	ErrNotFound = errors.New("login not found")

	// ErrOriginMismatch reports a login asked for on behalf of a site other
	// than the one recorded on it. This is the check that keeps a page from
	// being handed another site's password, so it is its own sentinel
	// rather than a flavour of ErrNotFound.
	ErrOriginMismatch = errors.New("login belongs to a different site")

	// ErrConflict reports a save that lost a race with another writer. The
	// answer is to look again and retry, never to overwrite.
	ErrConflict = errors.New("login changed since it was read")
)

// Backend is the storage a Service needs, already bound to one user's logins
// folder: every name is a single path segment inside it. Binding the folder
// and the user prefix below this interface is what makes "the browser
// surface cannot reach a secret outside the logins folder" structural.
type Backend interface {
	// List returns the names of the secrets directly in the folder. Entries
	// that are themselves folders are not logins and are not returned.
	List(ctx context.Context) ([]string, error)

	// Read returns a login's data and current version; found is false when
	// no secret has that name.
	Read(ctx context.Context, name string) (data map[string]any, version int, found bool, err error)

	// WriteCAS writes data only if the secret is still at version cas, with
	// 0 meaning "only if absent". A refusal satisfies errors.Is(ErrConflict).
	WriteCAS(ctx context.Context, name string, data map[string]any, cas int) error

	// Meta returns the secret's custom metadata; found is false when no
	// secret has that name.
	Meta(ctx context.Context, name string) (meta map[string]string, found bool, err error)

	// SetMeta merges meta into the secret's custom metadata.
	SetMeta(ctx context.Context, name string, meta map[string]string) error
}

// Login is what a listing reveals about one login: enough to tell two
// accounts on the same site apart, and never the password.
type Login struct {
	Name     string `json:"name"`
	Username string `json:"username"`
}

// SaveRequest asks for a login to be remembered. With Name set it updates
// that login; without, it updates the login for Origin that already has this
// Username, or creates a new one.
type SaveRequest struct {
	Origin   string
	Username string
	Password string
	Name     string
}

// Service answers a browser extension's questions over a Backend.
type Service struct {
	b   Backend
	now func() time.Time

	mu       sync.Mutex
	index    map[string]string // name → normalised origin
	indexAt  time.Time
	metaWarn bool // an unreadable-metadata warning has been logged
}

// New builds a Service over b.
func New(b Backend) *Service {
	return &Service{b: b, now: time.Now}
}

// validName reports whether name can be a login's secret name: one canonical
// path segment. Checked on every name that arrives from outside, so no
// request can address a path the folder binding did not intend.
func validName(name string) error {
	if err := kvpath.ValidateName(name); err != nil || strings.ContainsAny(name, `/\`) || strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: not a login name", ErrInvalid)
	}
	return nil
}

// siteIndex returns the name → origin index, rebuilding it when it is older
// than indexTTL.
//
// A login whose metadata cannot be read is left out rather than failing the
// listing: one unreadable entry must not hide every other login, and the
// usual cause — a policy without read on the metadata path — is persistent,
// so it is logged once rather than on every page load.
func (s *Service) siteIndex(ctx context.Context) (map[string]string, error) {
	s.mu.Lock()
	if s.index != nil && s.now().Sub(s.indexAt) < indexTTL {
		idx := s.index
		s.mu.Unlock()
		return idx, nil
	}
	s.mu.Unlock()

	names, err := s.b.List(ctx)
	if err != nil {
		return nil, err
	}

	var (
		wg       sync.WaitGroup
		resMu    sync.Mutex
		idx      = make(map[string]string, len(names))
		firstErr error
		failed   int
		sem      = make(chan struct{}, metaConcurrency)
	)
	for _, name := range names {
		if validName(name) != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()
			meta, found, err := s.b.Meta(ctx, name)
			resMu.Lock()
			defer resMu.Unlock()
			if err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			if !found {
				return
			}
			// Stored values are normalised again on the way in, so a login
			// whose metadata was written by hand (https://Example.com/)
			// still matches.
			if origin, err := NormalizeOrigin(meta[MetaURL]); err == nil {
				idx[name] = origin
			}
		}(name)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if failed > 0 && !s.metaWarn {
		s.metaWarn = true
		slog.Warn("some logins could not be matched to a site: their metadata could not be read (does the token's policy grant read on the KV metadata path?)",
			"unreadable", failed, "logins", len(names), "error", firstErr)
	}
	if failed == 0 {
		s.metaWarn = false
	}
	s.index, s.indexAt = idx, s.now()
	return idx, nil
}

// forget drops the index so the next listing reflects a save just made.
func (s *Service) forget() {
	s.mu.Lock()
	s.index = nil
	s.mu.Unlock()
}

// Match returns the logins recorded for origin's site, ordered by name.
func (s *Service) Match(ctx context.Context, origin string) ([]Login, error) {
	site, err := NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	idx, err := s.siteIndex(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for name, o := range idx {
		if o == site {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	out := make([]Login, 0, len(names))
	for _, name := range names {
		data, _, found, err := s.b.Read(ctx, name)
		if err != nil {
			return nil, err
		}
		if !found {
			continue // deleted since the index was built
		}
		username, _ := data[FieldUsername].(string)
		out = append(out, Login{Name: name, Username: username})
	}
	return out, nil
}

// storedSite reads the site recorded on a login, straight from the backend
// rather than from the index: this is the check a fill and a named save rest
// on, and a 30-second-old answer is not good enough for it.
func (s *Service) storedSite(ctx context.Context, name string) (string, error) {
	meta, found, err := s.b.Meta(ctx, name)
	if err != nil {
		return "", err
	}
	if !found {
		return "", ErrNotFound
	}
	site, err := NormalizeOrigin(meta[MetaURL])
	if err != nil {
		// A secret in the folder with no usable site on it is not a login
		// any page may be given.
		return "", ErrOriginMismatch
	}
	return site, nil
}

// Fill returns the credentials of the login called name, provided it is
// recorded for origin's site.
func (s *Service) Fill(ctx context.Context, name, origin string) (username, password string, err error) {
	site, err := NormalizeOrigin(origin)
	if err != nil {
		return "", "", err
	}
	if err := validName(name); err != nil {
		return "", "", err
	}
	stored, err := s.storedSite(ctx, name)
	if err != nil {
		return "", "", err
	}
	if stored != site {
		return "", "", ErrOriginMismatch
	}
	data, _, found, err := s.b.Read(ctx, name)
	if err != nil {
		return "", "", err
	}
	if !found {
		return "", "", ErrNotFound
	}
	password, ok := data[FieldPassword].(string)
	if !ok || password == "" {
		return "", "", fmt.Errorf("%w: it has no password", ErrNotFound)
	}
	username, _ = data[FieldUsername].(string)
	return username, password, nil
}

func validCredential(what, v string, allowControl bool) error {
	switch {
	case v == "":
		return fmt.Errorf("%w: %s is empty", ErrInvalid, what)
	case len(v) > maxCredential:
		return fmt.Errorf("%w: %s is too long", ErrInvalid, what)
	case strings.ContainsRune(v, 0):
		return fmt.Errorf("%w: %s contains a NUL", ErrInvalid, what)
	case !allowControl && strings.ContainsAny(v, "\r\n"):
		return fmt.Errorf("%w: %s contains a line break", ErrInvalid, what)
	}
	return nil
}

// Save remembers a login and returns the name it is stored under.
func (s *Service) Save(ctx context.Context, req SaveRequest) (string, error) {
	site, err := NormalizeOrigin(req.Origin)
	if err != nil {
		return "", err
	}
	if err := validCredential("username", req.Username, false); err != nil {
		return "", err
	}
	if err := validCredential("password", req.Password, true); err != nil {
		return "", err
	}
	defer s.forget()

	if req.Name != "" {
		if err := validName(req.Name); err != nil {
			return "", err
		}
		stored, err := s.storedSite(ctx, req.Name)
		if err != nil {
			return "", err
		}
		if stored != site {
			return "", ErrOriginMismatch
		}
		return req.Name, s.update(ctx, req.Name, req.Username, req.Password)
	}

	// No name: the same username on the same site is the same login.
	existing, err := s.Match(ctx, site)
	if err != nil {
		return "", err
	}
	for _, l := range existing {
		if l.Username == req.Username {
			return l.Name, s.update(ctx, l.Name, req.Username, req.Password)
		}
	}
	return s.create(ctx, site, req.Username, req.Password)
}

// update changes the two login fields of an existing secret, keeping every
// other field, with a check-and-set against the version it read.
func (s *Service) update(ctx context.Context, name, username, password string) error {
	data, version, found, err := s.b.Read(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	next := make(map[string]any, len(data)+2)
	for k, v := range data {
		next[k] = v
	}
	next[FieldUsername] = username
	next[FieldPassword] = password
	return s.b.WriteCAS(ctx, name, next, version)
}

// create writes a new login under the first free name for the site. The write
// is "only if absent", so a name taken by anything at all — another account,
// a secret someone put there by hand — is stepped over rather than replaced.
func (s *Service) create(ctx context.Context, site, username, password string) (string, error) {
	base := SiteName(site)
	data := map[string]any{FieldUsername: username, FieldPassword: password}
	for i := 1; i <= maxSiteLogins; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		err := s.b.WriteCAS(ctx, name, data, 0)
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return "", err
		}
		// The site is recorded second because the secret has to exist
		// first. If this fails the secret is left without a site, which
		// means it is never offered and never filled — inert rather than
		// misfiled — and the error says so.
		if err := s.b.SetMeta(ctx, name, map[string]string{MetaURL: site}); err != nil {
			return "", fmt.Errorf("saved %q but could not record its site, so it will not be offered: %w", name, err)
		}
		return name, nil
	}
	return "", fmt.Errorf("%w: this site already has %d logins", ErrInvalid, maxSiteLogins)
}
