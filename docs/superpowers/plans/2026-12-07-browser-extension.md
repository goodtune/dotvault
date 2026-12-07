# Browser Extension (Chrome) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Chrome MV3 extension that lists, fills and saves website logins from the user's dotvault key space through a narrow, origin-gated daemon API.

**Architecture:** A new static `browser` config section admits listed extension origins to four endpoints under `/api/v1/browser/`. `internal/logins` owns matching, fill and save over a store bound to the user's prefix; the site origin is KVv2 `custom_metadata` on each login secret. The extension (`extensions/chrome/`, no build step) talks to the daemon only from its service worker.

**Tech Stack:** Go (existing module, no new dependencies), plain JavaScript WebExtension (Manifest V3), `node --test` for the extension's pure logic.

**Spec:** `docs/superpowers/specs/2026-12-07-browser-extension-design.md`

## Global Constraints

- Default folder `logins`; data fields `username`, `password`; metadata key `dotvault.url`.
- Matching is exact origin (scheme + host + non-default port), lower-cased.
- Every `/api/v1/browser/` request needs an `Origin` listed in `browser.extension_origins`; all four endpoints are **POST** (Chrome omits `Origin` on extension GETs to permitted hosts, so a GET cannot be gated on it).
- The extension never calls `/api/v1/token`. Log lines carry secret path and site host only.
- `CGO_ENABLED=0`; no npm toolchain; all new config round-trips YAML ⇄ registry ⇄ `.reg`.
- Commits staged by path, never `git add -A`.

## Review Focus

- A login whose metadata is missing or unreadable (policy lacks `metadata/` read): listing must skip it and say so once, not fail the whole list.
- Two accounts on one site: both listed, save of a new username creates `-2` rather than overwriting.
- Save racing another writer: check-and-set refusal surfaces as a conflict, never a silent overwrite.
- Daemon not signed in / `browser` disabled / origin not admitted: three distinct popup messages.
- Page with no password field, or fields inside a cross-origin iframe: fill reports "no login form found" and types nothing.

---

### Task 1: Vault metadata calls

**Files:** Modify `internal/vault/client.go`; Test `internal/vault/metadata_test.go`

**Interfaces — Produces:**
- `func (c *Client) ReadKVv2CustomMetadata(ctx context.Context, mount, path string) (map[string]string, bool, error)` — `found=false` on 404.
- `func (c *Client) PatchKVv2CustomMetadata(ctx context.Context, mount, path string, meta map[string]string) error`

- [ ] Test against an `httptest` Vault: GET `/v1/kv/metadata/p` returns `custom_metadata`; 404 → `found=false`; PATCH sends `{"custom_metadata":{…}}` with `application/merge-patch+json`.
- [ ] Implement over `raw.KVv2(mount).GetMetadata` / `PatchMetadata`, recording `RecordVaultCall`.
- [ ] `go test ./internal/vault/` passes; commit.

### Task 2: `browser` config section

**Files:** Create `internal/config/browser.go`, `internal/config/browser_test.go`; Modify `internal/config/config.go` (field + `validate`), `internal/config/partial.go`, `internal/config/registry_windows.go`, `internal/regfile/regfile.go`, `internal/regfile/parse.go`, regfile round-trip test, `cmd/dotvault/main.go` (`staticSections`), `config.dev.yaml`

**Interfaces — Produces:**
- `type BrowserConfig struct { Enabled bool; Path string; ExtensionOrigins []string }` (yaml `enabled`, `path`, `extension_origins`)
- `const DefaultBrowserPath = "logins"`; `func (c *Config) BrowserPath() string`
- `func NormalizeExtensionOrigin(s string) (string, error)` — accepts `chrome-extension://`, `moz-extension://`, `safari-web-extension://` + a non-empty host, nothing after it.

Validation (whether or not enabled, except the last two): `path` single segment via `kvpath.CleanEditableRoot`; each origin normalised in place, duplicates an error; when enabled, `web.enabled` required, at least one origin required, and `path` must not equal an enrolment key or its group. Registry: `Browser` subkey — `Enabled` REG_DWORD (strict), `Path` REG_SZ, `ExtensionOrigins` REG_MULTI_SZ.

- [ ] Table tests for each rule above, then implement; round-trip test in `internal/regfile`; remote document carrying `browser` is refused.
- [ ] `go test ./internal/config/ ./internal/regfile/ ./cmd/dotvault/` passes; `GOOS=windows go vet ./internal/config/`; commit.

### Task 3: `internal/logins`

**Files:** Create `internal/logins/logins.go`, `origin.go`, `vaultbackend.go`, tests beside each

**Interfaces — Produces:**
- `func NormalizeOrigin(raw string) (string, error)` — http/https only; returns `scheme://host[:port]`.
- `type Backend interface { List(ctx) ([]string, error); Read(ctx, name) (data map[string]any, version int, found bool, err error); WriteCAS(ctx, name, data, cas int) error; Meta(ctx, name) (map[string]string, bool, error); SetMeta(ctx, name, map[string]string) error }`
- `func NewVaultBackend(c *vault.Client, kvMount, userPrefix, username, folder string) (Backend, error)`
- `type Service`; `func New(b Backend) *Service`
- `type Login struct { Name, Username string }`
- `func (s *Service) Match(ctx, origin string) ([]Login, error)`
- `func (s *Service) Fill(ctx, name, origin string) (username, password string, err error)`
- `func (s *Service) Save(ctx, SaveRequest{Origin, Username, Password, Name string}) (name string, err error)`
- Sentinels: `ErrNotFound`, `ErrOriginMismatch`, `ErrConflict`, `ErrInvalid`.

Rules: index (name → origin) cached 30s, dropped on Save. Save with `Name`: stored origin must equal `Origin`, merge into existing data, CAS at the read version. Without `Name`: update the login for that origin with the same username if one exists; else create with `cas=0` at `SiteName(origin)`, then `-2`…`-9` on collision. `SiteName`: host lower-cased, non-`[a-z0-9.-]` → `-`, non-default port appended as `-<port>`. Empty username or password → `ErrInvalid`.

- [ ] Tests on an in-memory backend for every rule and every Review Focus line that lives here; implement; commit.

### Task 4: Web endpoints

**Files:** Create `internal/web/browserext.go`, `internal/web/browserext_test.go`; Modify `internal/web/server.go` (`ServerConfig.Browser`, `ServerConfig.Logins`, route registration, `routeLabel`), `cmd/dotvault/main.go` (wiring)

**Interfaces — Consumes:** Task 2 `BrowserConfig`, Task 3 `Service`. **Produces:** `POST /api/v1/browser/{status,logins/match,logins/fill,logins/save}` plus `OPTIONS /api/v1/browser/`.

Gate `requireExtension`: `Origin` must be in the list (exact string) → else 403; sets `Access-Control-Allow-Origin: <origin>`, `Vary: Origin`. `status` → `{authenticated, path}`. Others 401 when no token or re-auth pending. Error mapping: `ErrInvalid` 400, `ErrNotFound` 404, `ErrOriginMismatch` 403, `ErrConflict` 409. Bodies capped at 64 KiB.

- [ ] Tests: no Origin, web origin, wrong extension ID, listed ID, preflight, each status code, password absent from `match`; routes absent when disabled.
- [ ] Implement, wire in `main.go`; `go test ./internal/web/ ./cmd/dotvault/`; commit.

### Task 5: Chrome extension

**Files:** Create `extensions/chrome/{manifest.json,background.js,lib/api.js,lib/fields.js,popup.html,popup.js,popup.css,options.html,options.js,icons/*}`, `extensions/chrome/test/*.test.js`, `extensions/README.md`; Modify `Makefile` (`extension-test`, `extension-zip`), `.github/workflows/test.yml`

`lib/api.js` exports `call(base, path, body)` and maps HTTP status → `{kind: 'unreachable'|'not-admitted'|'disabled'|'signed-out'|'conflict'|'error'}`. `lib/fields.js` exports `findLoginFields(document)` → `{username, password}|null` and `fill(fields, creds)` (sets value, dispatches `input` + `change`). Manifest pins `key`; resulting ID recorded in the README and `config.dev.yaml`.

- [ ] `node --test` for status mapping and field detection (fake DOM objects); implement; load unpacked in Chromium via Playwright against the dev daemon for list → fill → save; commit.

### Task 6: Docs

**Files:** Create `docs/guide/browser-extension.md`; Modify `docs/configuration/config-reference.md`, `mkdocs` nav if present, `CLAUDE.md` (config section bullet, architecture tree, routes, security list, registry coverage)

- [ ] Write, commit, run `/precommit-review`, address findings, push, open draft PR.
