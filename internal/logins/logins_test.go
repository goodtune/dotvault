package logins

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"
)

// memBackend is an in-memory Backend with KVv2's check-and-set semantics.
type memBackend struct {
	mu       sync.Mutex
	data     map[string]map[string]any
	version  map[string]int
	meta     map[string]map[string]string
	metaErr  map[string]error  // per-name Meta failure
	readErr  error             // Read failure
	metaSays map[string]string // per-name site the metadata endpoint reports, when it differs from what a read returns
	setErr   error             // SetMeta failure
	metaGets int
	onRead   func(name string) // runs inside Read, after the copy is taken
}

func newMem() *memBackend {
	return &memBackend{
		data:     map[string]map[string]any{},
		version:  map[string]int{},
		meta:     map[string]map[string]string{},
		metaErr:  map[string]error{},
		metaSays: map[string]string{},
	}
}

func (m *memBackend) put(name, site, user, pass string) {
	m.data[name] = map[string]any{FieldUsername: user, FieldPassword: pass}
	m.version[name]++
	if site != "" {
		m.meta[name] = map[string]string{MetaURL: site}
	}
}

func (m *memBackend) List(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for n := range m.data {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (m *memBackend) Read(_ context.Context, name string) (*Entry, error) {
	m.mu.Lock()
	if m.readErr != nil {
		defer m.mu.Unlock()
		return nil, m.readErr
	}
	d, ok := m.data[name]
	e := &Entry{Data: map[string]any{}, Version: m.version[name], Meta: map[string]string{}}
	for k, val := range d {
		e.Data[k] = val
	}
	for k, val := range m.meta[name] {
		e.Meta[k] = val
	}
	hook := m.onRead
	m.mu.Unlock()
	if hook != nil {
		hook(name)
	}
	if !ok {
		return nil, nil
	}
	return e, nil
}

func (m *memBackend) WriteCAS(_ context.Context, name string, data map[string]any, cas int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.version[name] != cas {
		return fmt.Errorf("%w: at %d, wanted %d", ErrConflict, m.version[name], cas)
	}
	m.data[name] = data
	m.version[name]++
	return nil
}

func (m *memBackend) Meta(_ context.Context, name string) (map[string]string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metaGets++
	if err := m.metaErr[name]; err != nil {
		return nil, false, err
	}
	if _, ok := m.data[name]; !ok {
		return nil, false, nil
	}
	if site, ok := m.metaSays[name]; ok {
		return map[string]string{MetaURL: site}, true, nil
	}
	return m.meta[name], true, nil
}

func (m *memBackend) SetMeta(_ context.Context, name string, meta map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.setErr != nil {
		return m.setErr
	}
	if m.meta[name] == nil {
		m.meta[name] = map[string]string{}
	}
	for k, v := range meta {
		m.meta[name][k] = v
	}
	return nil
}

var ctx = context.Background()

func TestNormalizeOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com":                  "https://example.com",
		"https://Example.COM/login?next=/#top": "https://example.com",
		"https://example.com:443/":             "https://example.com",
		"https://example.com:8443":             "https://example.com:8443",
		"http://localhost:3000/x":              "http://localhost:3000",
		"http://example.com:80":                "http://example.com",
		"https://[::1]:8443/":                  "https://[::1]:8443",
	} {
		got, err := NormalizeOrigin(in)
		if err != nil || got != want {
			t.Errorf("NormalizeOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "example.com", "file:///etc/passwd", "chrome://settings", "about:blank",
		"chrome-extension://abc/popup.html", "javascript:alert(1)", "https://", "https://user:pw@example.com"} {
		if got, err := NormalizeOrigin(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("NormalizeOrigin(%q) = %q, %v; want ErrInvalid", in, got, err)
		}
	}
}

func TestSiteName(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com":      "example.com",
		"https://example.com:8443": "example.com-8443",
		"https://[::1]:8443":       "1-8443",
		"http://localhost:3000":    "localhost-3000",
		"https://bücher.example":   "b-cher.example",
	} {
		if got := SiteName(in); got != want {
			t.Errorf("SiteName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Matching is on the whole origin: a subdomain, another scheme and another
// port are all different sites.
func TestMatchIsExactOrigin(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.put("example.com-2", "https://example.com", "bob", "pw2")
	m.put("accounts", "https://accounts.example.com", "alice", "pw3")
	m.put("plain", "http://example.com", "alice", "pw4")
	m.put("port", "https://example.com:8443", "alice", "pw5")
	m.put("handwritten", "https://Other.example/", "carol", "pw6")
	m.put("no-site", "", "dave", "pw7")
	s := New(m)

	got, err := s.Match(ctx, "https://example.com/login")
	if err != nil {
		t.Fatal(err)
	}
	want := []Login{{"example.com", "alice"}, {"example.com-2", "bob"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Match = %v, want %v", got, want)
	}
	if got, _ := s.Match(ctx, "https://other.example"); len(got) != 1 || got[0].Name != "handwritten" {
		t.Errorf("a hand-written origin was not normalised on the way in: %v", got)
	}
	if got, _ := s.Match(ctx, "https://nothing.example"); got == nil || len(got) != 0 {
		t.Errorf("no match must be an empty list, got %#v", got)
	}
}

// One login whose metadata cannot be read must not hide the others.
func TestMatchSkipsUnreadableMetadata(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.put("example.com-2", "https://example.com", "bob", "pw2")
	m.metaErr["example.com-2"] = errors.New("permission denied")
	got, err := New(m).Match(ctx, "https://example.com")
	if err != nil || len(got) != 1 || got[0].Username != "alice" {
		t.Errorf("Match = %v, %v; want alice alone", got, err)
	}
}

func TestIndexIsCachedThenExpires(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	s := New(m)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }

	s.Match(ctx, "https://example.com")
	s.Match(ctx, "https://example.com")
	if m.metaGets != 1 {
		t.Errorf("metadata read %d times within the TTL, want 1", m.metaGets)
	}
	now = now.Add(indexTTL + time.Second)
	s.Match(ctx, "https://example.com")
	if m.metaGets != 2 {
		t.Errorf("metadata read %d times after the TTL, want 2", m.metaGets)
	}
}

func TestFill(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.put("no-site", "", "dave", "pw7")
	m.data["no-password"] = map[string]any{FieldUsername: "erin"}
	m.version["no-password"] = 1
	m.meta["no-password"] = map[string]string{MetaURL: "https://example.com"}
	s := New(m)

	u, p, err := s.Fill(ctx, "example.com", "https://example.com/login")
	if err != nil || u != "alice" || p != "pw1" {
		t.Errorf("Fill = %q, %q, %v", u, p, err)
	}

	for _, tc := range []struct {
		name, origin string
		want         error
	}{
		{"example.com", "https://evil.example", ErrOriginMismatch},
		{"example.com", "http://example.com", ErrOriginMismatch},
		{"example.com", "https://example.com:8443", ErrOriginMismatch},
		{"no-site", "https://example.com", ErrOriginMismatch},
		{"missing", "https://example.com", ErrNotFound},
		{"no-password", "https://example.com", ErrNotFound},
		{"../gh", "https://example.com", ErrInvalid},
		{"a/b", "https://example.com", ErrInvalid},
		{"", "https://example.com", ErrInvalid},
		{"example.com", "file:///x", ErrInvalid},
	} {
		u, p, err := s.Fill(ctx, tc.name, tc.origin)
		if !errors.Is(err, tc.want) || u != "" || p != "" {
			t.Errorf("Fill(%q, %q) = %q, %q, %v; want %v and no credentials", tc.name, tc.origin, u, p, err, tc.want)
		}
	}
}

// The site check reads the backend, not the index: a login re-pointed at
// another site must stop being fillable for the old one at once.
func TestFillDoesNotTrustTheIndex(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	s := New(m)
	s.Match(ctx, "https://example.com") // warm the index
	m.meta["example.com"][MetaURL] = "https://moved.example"
	if _, _, err := s.Fill(ctx, "example.com", "https://example.com"); !errors.Is(err, ErrOriginMismatch) {
		t.Errorf("Fill = %v, want ErrOriginMismatch", err)
	}
}

func TestSaveCreatesThenUpdates(t *testing.T) {
	m := newMem()
	s := New(m)

	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com/signup", Username: "alice", Password: "pw1"})
	if err != nil || name != "example.com" {
		t.Fatalf("Save = %q, %v", name, err)
	}
	if got := m.meta[name][MetaURL]; got != "https://example.com" {
		t.Errorf("site recorded as %q", got)
	}

	// Same username again is the same login, changed.
	name, err = s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2"})
	if err != nil || name != "example.com" || m.data[name][FieldPassword] != "pw2" || m.version[name] != 3 { // created, marker removed, updated
		t.Errorf("update: %q, %v, %v, v%d", name, err, m.data[name], m.version[name])
	}

	// A second account on the site gets its own secret; the first is intact.
	name, err = s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "bob", Password: "pw3"})
	if err != nil || name != "example.com-2" {
		t.Errorf("second account: %q, %v", name, err)
	}
	if m.data["example.com"][FieldUsername] != "alice" || m.data["example.com"][FieldPassword] != "pw2" {
		t.Errorf("first account disturbed: %v", m.data["example.com"])
	}
	got, _ := s.Match(ctx, "https://example.com")
	if len(got) != 2 {
		t.Errorf("a save must be visible to the next listing: %v", got)
	}
}

// A name already taken by something that is not this site's login is stepped
// over, never overwritten.
func TestSaveNeverOverwritesAnOccupiedName(t *testing.T) {
	m := newMem()
	m.put("example.com", "", "by-hand", "keep-me") // no site recorded
	name, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw1"})
	if err != nil || name != "example.com-2" {
		t.Fatalf("Save = %q, %v", name, err)
	}
	if m.data["example.com"][FieldPassword] != "keep-me" {
		t.Errorf("occupied name overwritten: %v", m.data["example.com"])
	}
}

func TestSaveByNamePreservesOtherFieldsAndChecksSite(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.data["example.com"]["notes"] = "recovery codes in the safe"
	s := New(m)

	if _, err := s.Save(ctx, SaveRequest{Origin: "https://evil.example", Username: "x", Password: "y", Name: "example.com"}); !errors.Is(err, ErrOriginMismatch) {
		t.Errorf("cross-site save = %v, want ErrOriginMismatch", err)
	}
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "x", Password: "y", Name: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("save to a missing name = %v, want ErrNotFound", err)
	}
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice2", Password: "pw9", Name: "example.com"}); err != nil {
		t.Fatal(err)
	}
	d := m.data["example.com"]
	if d[FieldUsername] != "alice2" || d[FieldPassword] != "pw9" || d["notes"] != "recovery codes in the safe" {
		t.Errorf("after update: %v", d)
	}
}

// A writer landing between the read and the write must win; the save reports
// a conflict instead of replacing what it never saw.
func TestSaveReportsALostRace(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	s := New(m)
	var once sync.Once
	m.onRead = func(name string) {
		once.Do(func() {
			m.mu.Lock()
			m.data[name] = map[string]any{FieldUsername: "alice", FieldPassword: "theirs"}
			m.version[name]++
			m.mu.Unlock()
		})
	}
	_, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "mine", Name: "example.com"})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Save = %v, want ErrConflict", err)
	}
	if m.data["example.com"][FieldPassword] != "theirs" {
		t.Errorf("the other writer's change was overwritten: %v", m.data["example.com"])
	}
}

func TestSaveRefusesBadInput(t *testing.T) {
	s := New(newMem())
	for _, req := range []SaveRequest{
		{Origin: "https://example.com", Username: "", Password: "pw"},
		{Origin: "https://example.com", Username: "alice", Password: ""},
		{Origin: "https://example.com", Username: "a\nb", Password: "pw"},
		{Origin: "https://example.com", Username: "alice", Password: "p\x00w"},
		{Origin: "https://example.com", Username: "alice", Password: string(make([]byte, maxCredential+1))},
		{Origin: "about:blank", Username: "alice", Password: "pw"},
		{Origin: "https://example.com", Username: "alice", Password: "pw", Name: "a/b"},
	} {
		if name, err := s.Save(ctx, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("Save(%+v) = %q, %v; want ErrInvalid", SaveRequest{Origin: req.Origin, Name: req.Name}, name, err)
		}
	}
}

func TestSaveSiteFullAndMetadataFailure(t *testing.T) {
	m := newMem()
	for i := 1; i <= maxSiteLogins; i++ {
		n := "example.com"
		if i > 1 {
			n = fmt.Sprintf("example.com-%d", i)
		}
		m.put(n, "https://example.com", fmt.Sprintf("user%d", i), "pw")
	}
	if _, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "one-more", Password: "pw"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("tenth login = %v, want ErrInvalid", err)
	}

	m = newMem()
	m.setErr = errors.New("permission denied")
	s := New(m)
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw"}); err == nil {
		t.Fatal("a save whose site could not be recorded must not report success")
	}
	// The orphan is inert: never offered, never filled.
	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 0 {
		t.Errorf("orphan offered: %v", got)
	}
	if _, _, err := s.Fill(ctx, "example.com", "https://example.com"); !errors.Is(err, ErrOriginMismatch) {
		t.Errorf("orphan fill = %v, want ErrOriginMismatch", err)
	}
}

// A name an enrolment writes is not a login, whatever is stored at it.
func TestReservedNamesAreNeverLogins(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "engine", "engine-secret")
	s := New(m, WithReserved(func(name string) bool { return name == "example.com" }))

	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 0 {
		t.Errorf("reserved name offered: %v", got)
	}
	if _, _, err := s.Fill(ctx, "example.com", "https://example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("reserved fill = %v, want ErrNotFound", err)
	}
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "x", Password: "y", Name: "example.com"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("reserved named save = %v, want ErrNotFound", err)
	}
	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw"})
	if err != nil || name != "example.com-2" {
		t.Errorf("create beside a reserved name = %q, %v; want example.com-2", name, err)
	}
	if m.data["example.com"][FieldPassword] != "engine-secret" {
		t.Error("the reserved secret was written")
	}
}

// A listing that started before a save must not be kept afterwards: it does
// not contain the new login, and caching it would hide that login for a TTL.
func TestIndexBuiltAcrossASaveIsNotKept(t *testing.T) {
	m := newMem()
	m.put("other", "https://other.example", "o", "pw")
	s := New(m)

	// Simulate the interleaving: a build has read its generation, then a
	// save lands and forgets, then the build installs.
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	stale := s.gen != gen
	s.mu.Unlock()
	if !stale {
		t.Fatal("a save did not invalidate builds in flight")
	}
	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 1 {
		t.Errorf("the saved login is not offered: %v", got)
	}
}

// Update-versus-create is decided on a fresh listing: a login that appeared
// since the index was built (saved on another machine) is updated, not
// duplicated.
func TestUnnamedSaveDoesNotTrustAStaleIndex(t *testing.T) {
	m := newMem()
	s := New(m)
	s.Match(ctx, "https://example.com") // index built while the site has no logins
	m.put("example.com", "https://example.com", "alice", "old")

	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "new"})
	if err != nil || name != "example.com" {
		t.Fatalf("Save = %q, %v; want an update of example.com", name, err)
	}
	if _, dup := m.data["example.com-2"]; dup || m.data["example.com"][FieldPassword] != "new" {
		t.Errorf("duplicated instead of updated: %v", m.data)
	}
}

func TestControlCharactersAreNotLoginNames(t *testing.T) {
	s := New(newMem())
	for _, name := range []string{"a\tb", "a\x1bb", "a\x7f"} {
		if _, _, err := s.Fill(ctx, name, "https://example.com"); !errors.Is(err, ErrInvalid) {
			t.Errorf("Fill(%q) = %v, want ErrInvalid", name, err)
		}
	}
}

// A token that can write data but not metadata fails every save the same
// way. Retrying must not write the password again under a new name each
// time; and once the policy is fixed, the retry completes the first one.
func TestRepeatedSaveWithFailingMetadataDoesNotMultiply(t *testing.T) {
	m := newMem()
	m.setErr = errors.New("permission denied")
	s := New(m)
	req := SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw1"}
	for i := 0; i < 4; i++ {
		if _, err := s.Save(ctx, req); err == nil {
			t.Fatal("a save whose site could not be recorded reported success")
		}
	}
	if len(m.data) != 1 {
		t.Fatalf("%d secrets written by 4 failed saves, want 1: %v", len(m.data), m.data)
	}

	m.setErr = nil
	req.Password = "pw2"
	name, err := s.Save(ctx, req)
	if err != nil || name != "example.com" || len(m.data) != 1 {
		t.Fatalf("Save after the fix = %q, %v, %d secrets", name, err, len(m.data))
	}
	if m.data["example.com"][FieldPassword] != "pw2" || m.meta["example.com"][MetaURL] != "https://example.com" {
		t.Errorf("orphan not completed: %v %v", m.data["example.com"], m.meta["example.com"])
	}
	if _, pending := m.data["example.com"][FieldPending]; pending {
		t.Errorf("a finished orphan still carries the pending marker: %v", m.data["example.com"])
	}
}

// A partial index is used once and not kept, so a metadata read that failed
// in passing does not make an existing login look absent for a whole TTL.
func TestPartialIndexIsNotCached(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.metaErr["example.com"] = errors.New("timeout")
	s := New(m)
	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 0 {
		t.Fatalf("Match with unreadable metadata = %v", got)
	}
	delete(m.metaErr, "example.com")
	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 1 {
		t.Errorf("the failure was cached: %v", got)
	}
}

// KVv2 keeps a soft-deleted secret's metadata; with no data left it is not a
// login to offer.
func TestMatchSkipsALoginWithNoData(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.data["example.com"] = map[string]any{}
	if got, _ := New(m).Match(ctx, "https://example.com"); len(got) != 0 {
		t.Errorf("Match = %v, want nothing", got)
	}
}

// The site and the password are taken from one read. If the metadata endpoint
// still says the old site while the secret now belongs to another, the old
// site's page gets nothing — in particular not the replacement's password.
func TestFillChecksTheSiteThatCameWithThePassword(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://other.example", "mallory", "replacement-pw")
	m.metaSays["example.com"] = "https://example.com" // a separate request's stale answer
	s := New(m)
	u, p, err := s.Fill(ctx, "example.com", "https://example.com")
	if !errors.Is(err, ErrOriginMismatch) || u != "" || p != "" {
		t.Fatalf("Fill = %q, %q, %v; want ErrOriginMismatch and nothing", u, p, err)
	}
	// And the stale index does not get it listed either.
	if got, _ := s.Match(ctx, "https://example.com"); len(got) != 0 {
		t.Errorf("Match offered a login whose own read says another site: %v", got)
	}
	// Nor written to by a save for the old site.
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "mallory", Password: "x", Name: "example.com"}); !errors.Is(err, ErrOriginMismatch) {
		t.Errorf("named Save = %v, want ErrOriginMismatch", err)
	}
	if m.data["example.com"][FieldPassword] != "replacement-pw" {
		t.Error("the other site's login was written")
	}
}

// An ordinary secret in the folder that happens to share the username is not
// an interrupted save. Saving a website login must leave it exactly as it
// was and take the next name.
func TestSaveDoesNotTakeOverAnOrdinarySecret(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]any
	}{
		{"same username, no site anywhere", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me"}},
		{"same username, url for another site", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldURL: "https://other.example"}},
		{"same username, url that is not a site", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldURL: "see the wiki"}},
		{"same username, a page address on this site", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldURL: "https://example.com/account/login"}},
		// Everything an ordinary secret can legitimately hold, including a
		// url that is exactly the site's origin. None of it says a save of
		// ours created the secret.
		{"same username, url exactly the origin", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldURL: "https://example.com"}},
		{"pending marker for another site", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldPending: "https://other.example"}},
		{"pending marker for this site, another username", map[string]any{FieldUsername: "bob", FieldPassword: "keep-me", FieldPending: "https://example.com"}},
		{"pending marker that is not a string", map[string]any{FieldUsername: "alice", FieldPassword: "keep-me", FieldPending: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMem()
			m.data["example.com"] = tc.data
			m.version["example.com"] = 1
			name, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "new"})
			if err != nil || name != "example.com-2" {
				t.Fatalf("Save = %q, %v; want example.com-2", name, err)
			}
			if m.data["example.com"][FieldPassword] != "keep-me" || m.version["example.com"] != 1 || len(m.meta["example.com"]) != 0 {
				t.Errorf("the ordinary secret was changed: %v v%d meta %v", m.data["example.com"], m.version["example.com"], m.meta["example.com"])
			}
		})
	}
}

func TestSaveRecordsTheSiteInTheSecretToo(t *testing.T) {
	m := newMem()
	s := New(m)
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com/login", Username: "alice", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	d := m.data["example.com"]
	if got := d[FieldURL]; got != "https://example.com" {
		t.Errorf("url field = %v", got)
	}
	// A finished save leaves no pending marker behind.
	if _, pending := d[FieldPending]; pending {
		t.Errorf("a completed login still carries the pending marker: %v", d)
	}
}

// While the site cannot be recorded, the secret stays marked as an
// unfinished save — that mark, and nothing else, is what a retry looks for.
func TestUnfinishedSaveCarriesThePendingMarker(t *testing.T) {
	m := newMem()
	m.setErr = errors.New("permission denied")
	s := New(m)
	if _, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw"}); err == nil {
		t.Fatal("want an error")
	}
	if got := m.data["example.com"][FieldPending]; got != "https://example.com" {
		t.Fatalf("pending marker = %v", got)
	}
	// A different account retrying on the same site does not finish
	// someone else's save; it gets its own name.
	m.setErr = nil
	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "bob", Password: "pw"})
	if err != nil || name != "example.com-2" {
		t.Errorf("Save for another account = %q, %v", name, err)
	}
	if m.data["example.com"][FieldUsername] != "alice" {
		t.Errorf("alice's unfinished save was taken: %v", m.data["example.com"])
	}
}

// The login an unnamed save picked from the listing may be another account's
// by the time it is written. The username is checked on the read whose
// version guards the write, so that account is left alone.
func TestUnnamedSaveRechecksTheUsernameBeforeWriting(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	s := New(m)
	reads := 0
	m.onRead = func(name string) {
		if name != "example.com" {
			return
		}
		reads++
		if reads == 1 { // the listing's read; the update's read comes next
			m.mu.Lock()
			m.data[name] = map[string]any{FieldUsername: "carol", FieldPassword: "carols-pw"}
			m.version[name]++
			m.mu.Unlock()
		}
	}
	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2"})
	if err != nil || name != "example.com-2" {
		t.Fatalf("Save = %q, %v; want a new login example.com-2", name, err)
	}
	if d := m.data["example.com"]; d[FieldUsername] != "carol" || d[FieldPassword] != "carols-pw" {
		t.Errorf("another account's login was overwritten: %v", d)
	}
}

// An update leaves an existing url alone whatever its type; only a secret
// with no url field at all is given one.
func TestUpdateKeepsAURLFieldOfAnyType(t *testing.T) {
	for _, existing := range []any{
		"https://example.com/account/login",
		"",
		nil,
		[]any{"https://example.com", "https://example.org"},
		map[string]any{"login": "https://example.com/login"},
		float64(7),
	} {
		m := newMem()
		m.put("example.com", "https://example.com", "alice", "pw1")
		m.data["example.com"][FieldURL] = existing
		if _, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2", Name: "example.com"}); err != nil {
			t.Fatal(err)
		}
		d := m.data["example.com"]
		if d[FieldPassword] != "pw2" || fmt.Sprint(d[FieldURL]) != fmt.Sprint(existing) {
			t.Errorf("url %#v became %#v", existing, d[FieldURL])
		}
	}
}

// An update changes the username and password and nothing else: a url the
// secret already carries is its owner's, not the save's.
func TestUpdateKeepsAnExistingURLField(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	m.data["example.com"][FieldURL] = "https://example.com/account/login"
	if _, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2"}); err != nil {
		t.Fatal(err)
	}
	d := m.data["example.com"]
	if d[FieldPassword] != "pw2" || d[FieldURL] != "https://example.com/account/login" {
		t.Errorf("after update: %v", d)
	}
}

// A login re-pointed at another site after the listing but before the write
// is not written to; the save makes a new login for this site instead.
func TestUnnamedSaveSkipsALoginRepointedSinceTheListing(t *testing.T) {
	m := newMem()
	m.put("example.com", "https://example.com", "alice", "pw1")
	s := New(m)
	reads := 0
	m.onRead = func(name string) {
		if name != "example.com" {
			return
		}
		reads++
		if reads == 1 { // the listing's read; the update's read comes next
			m.mu.Lock()
			m.meta[name][MetaURL] = "https://moved.example"
			m.mu.Unlock()
		}
	}
	name, err := s.Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2"})
	if err != nil || name != "example.com-2" {
		t.Fatalf("Save = %q, %v; want a new login example.com-2", name, err)
	}
	if m.data["example.com"][FieldPassword] != "pw1" {
		t.Errorf("the re-pointed login was written: %v", m.data["example.com"])
	}
}

// A marker left on a finished login (its removal is best effort) goes with
// the login's next save.
func TestUpdateRemovesALeftoverPendingMarker(t *testing.T) {
	for _, named := range []string{"example.com", ""} {
		m := newMem()
		m.put("example.com", "https://example.com", "alice", "pw1")
		m.data["example.com"][FieldPending] = "https://example.com"
		if _, err := New(m).Save(ctx, SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw2", Name: named}); err != nil {
			t.Fatal(err)
		}
		d := m.data["example.com"]
		if _, pending := d[FieldPending]; pending || d[FieldPassword] != "pw2" {
			t.Errorf("named=%q: after update %v", named, d)
		}
	}
}

// A read that fails while a retry is looking at an occupied name is an error
// to report, not a reason to write the password again under the next name.
func TestRetryDoesNotDuplicateWhenTheOrphanCannotBeRead(t *testing.T) {
	m := newMem()
	m.setErr = errors.New("permission denied")
	s := New(m)
	req := SaveRequest{Origin: "https://example.com", Username: "alice", Password: "pw"}
	if _, err := s.Save(ctx, req); err == nil {
		t.Fatal("want an error")
	}
	m.setErr = nil
	// The listing finds nothing (the orphan has no site), the create hits
	// the occupied name, and the read of it fails.
	boom := errors.New("vault is unwell")
	m.onRead = func(string) { m.mu.Lock(); m.readErr = boom; m.mu.Unlock() }
	m.readErr = boom
	if _, err := s.Save(ctx, req); !errors.Is(err, boom) {
		t.Fatalf("Save = %v, want the read error", err)
	}
	if len(m.data) != 1 {
		t.Errorf("a duplicate was written: %v", m.data)
	}
}
