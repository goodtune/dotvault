# Browser extensions: dotvault as a password manager (issue #189)

Status: design, approved in conversation 2026-12-07. Chrome (Chromium MV3) first; Safari follows; Firefox after that.

## Intent

Let a user fill and save website logins from their own dotvault key space, through a browser extension that talks to the local daemon. The daemon stays the only holder of the Vault token; the extension only ever asks it questions about logins.

## Goals

- On a site, the extension offers the logins that belong to that site and fills one when the user asks.
- The site ↔ secret association lives on the secret, so it follows the user across machines and rebuilds.
- A new or changed login can be saved back to dotvault.
- Works against the daemon's default loopback address with no setup in the extension; one per-install setting for a non-default address.
- The extension never requests or holds a Vault token.

## Non-goals (this release)

- Safari and Firefox packaging (the extension code is written to be portable; packaging comes next).
- Autofill without a user gesture, TOTP, passkeys, credit cards, password generation, import from other managers.
- Chrome Web Store publication. The first deliverable is loaded unpacked or from a release zip.
- Reaching a daemon on another machine.

## Anti-goals

- **Widening what a web page can do.** No web origin gains any access; only an extension origin an administrator listed is admitted.
- **Admitting the extension to the whole API.** It gets a narrow login surface, not `/api/v1/token`, the config download, SSH remotes, or secrets outside the logins folder.
- **Filling without the user asking**, or filling a login into a site whose origin does not match the one stored on the secret.
- **Logging usernames, passwords or full URLs.** Log lines carry the secret path and the site host only.

## Approaches

**Transport.**

1. *Loopback HTTP with an admitted extension origin (chosen).* The extension calls `http://127.0.0.1:9000` using host permissions; the browser stamps `Origin: chrome-extension://<id>`, which a web page cannot forge. Matches the issue's "default address out of the box, per-install setting otherwise", needs nothing installed beside the daemon, and works the same in Safari and Firefox. Cost: `web.enabled` must be on, and the daemon needs a deliberate admission rule.
2. *Native messaging.* The browser launches `dotvault` as a host process that relays to the API socket. No port, works with `web.enabled` off, and the browser enforces which extension may connect. Cost: a host manifest installed per browser per OS (registry keys on Windows), a second protocol to maintain, and Safari only allows native messaging to a containing app — so Safari would need a different transport anyway. Rejected for the first release; it can be added later as a second transport over the same daemon handlers.
3. *Admit the extension origin to the existing secrets API.* Least code, but the extension would do the site matching itself, which means reading every secret's metadata in the browser, and the existing API is wider than a password manager needs. Rejected.

**Where the association lives.**

1. *KVv2 `custom_metadata` on the secret, daemon-side cache (chosen).* Travels with the secret; readable without revealing the secret's data. The daemon keeps a short in-memory index (folder listing + one metadata read per login) so a page load is not N Vault calls.
2. *Browser storage only.* Lost on rebuild; rejected by the issue's own goal.
3. *A single index secret.* One read, but two writers race on it and it drifts from the secrets it describes. Rejected.

## Design

### Storage

Logins live in one folder of the user's key space, default `logins/`, one secret per login (`logins/<name>`), respecting the existing one-folder-deep layout. Data fields: `username`, `password`, and `url` — the site the login was saved for, kept for a person reading the secret and written only when the secret has no `url` already. A new login also briefly carries `dotvault_pending_site`, removed once the site is in the metadata; it is what lets a save whose metadata write failed be recognised and finished. Other fields are preserved untouched. `custom_metadata`: `dotvault.url` — the site origin (`https://github.com`), the one value matching uses. The secret name defaults to the site host, with `-2`, `-3`… for further accounts on the same site.

Matching is exact origin (scheme + host + port) by default. No public-suffix matching in this release: `accounts.example.com` and `example.com` are different sites unless the user saves a login for each.

### Daemon: config

New static section, default disabled, refused in a remote document, not user-overridable, round-tripping through YAML, registry and `.reg` like every other section:

```yaml
browser:
  enabled: true
  path: logins                       # folder in the user's key space
  extension_origins:                 # exact origins admitted
    - chrome-extension://<id>
```

Requires `web.enabled` (validated). `path` is a single segment (`kvpath.CleanEditableRoot`). A name in the folder that an enrolment writes is excluded at run time rather than refused at load, because enrolments are dynamic configuration. It is independent of `web.editable_paths`: the browser surface is admitted by this section alone, and the web UI's editing rule is unchanged.

### Daemon: API

All under `/api/v1/browser/`, registered only when `browser.enabled`, every request requiring an `Origin` that is in `extension_origins`; anything else is 403. Responses carry `Access-Control-Allow-Origin` for that exact origin only, and preflight is answered for it. No CSRF token: the exact-origin check is the control, as for the browser POSTs under `/ui/`.

**Every endpoint is a POST**, including the two that only read. Chrome does not attach `Origin` to a GET an extension sends to a host it holds permission for, so a GET could not be gated on the header at all; a POST always carries it.

- `POST /api/v1/browser/status` — `{authenticated, path, version}`; lets the extension show "sign in to dotvault" instead of failing.
- `POST /api/v1/browser/logins/match` `{origin}` — `{logins: [{name, username}]}` for that origin. Never a password.
- `POST /api/v1/browser/logins/fill` `{name, origin}` — `{username, password}`; refused unless the secret's stored origin equals `origin`. Logged (path + host) like a reveal.
- `POST /api/v1/browser/logins/save` `{origin, username, password, name?}` — create, or update with check-and-set when `name` exists. A create writes the data with a pending marker, then `custom_metadata`, then the data again without the marker.

`internal/vault` gains `ReadKVv2CustomMetadata` / `PatchKVv2CustomMetadata`. A new leaf-ish package `internal/logins` owns the index, matching and the save rules, over the same `vaultfs.Store` binding so no request can address another user's subtree.

Policy note for operators: the token needs `read`, `list` and `patch` on `<kv_mount>/metadata/<user_prefix>…/logins/*` in addition to the data path.

### Extension (`extensions/chrome/`, MV3, no build step)

- `manifest.json`: `host_permissions` for `http://127.0.0.1/*`, `http://localhost/*` and `http://[::1]/*`; `activeTab`, `scripting`, `storage`. No broad `<all_urls>` content script — the fill script is injected into the active tab on the user's click.
- Service worker: the only part that talks to the daemon.
- Popup (toolbar button): lists matching logins for the active tab; clicking one fills the page's username/password fields; "Save login" form pre-filled from the page; a clear state for daemon unreachable / not signed in / not enabled.
- Options page: daemon address (default `http://127.0.0.1:9000`).
- A fixed `key` in the manifest so the unpacked extension has a stable ID to put in `extension_origins`.

Plain JS, vanilla DOM, shared code written against the `browser`/`chrome` WebExtensions API so the Safari and Firefox ports are packaging work.

### Testing

Go unit tests for config validation and round-trip, the origin gate (web origin, wrong extension, missing Origin, preflight), matching, fill-origin refusal, check-and-set on save, and the Vault backend over a fake KVv2 HTTP API. The extension's daemon client and its two injected functions have Node tests. As built, there is no automated browser test in the repository: the end-to-end path was checked by hand-driven Playwright against Chromium and a `vault server -dev`, and the toolbar click itself cannot be automated.

## Calls I made (correct any of these)

- Loopback HTTP, not native messaging, for the first release.
- A dedicated `browser` section and narrow endpoints, rather than reusing `web.editable_paths` and the secrets API.
- One folder (`logins/`), one secret per login, origin in `custom_metadata` under `dotvault.url`.
- Exact-origin matching only; fill only on an explicit click in the popup (no in-page icons, no auto-submit, no "save this password?" prompt on form submit yet).
- Unpacked/zip distribution with a pinned extension ID; store publication later.

## Left to the builder

Field-detection heuristics in the fill script, the index cache TTL (30s as built, dropped on save; hooking it to the change notices is left for later), popup styling (reuse the web UI's palette).
