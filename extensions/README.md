# Browser extensions

Browser extensions that fill and save website logins from the user's dotvault key space, through the local dotvault daemon. The user guide is [docs/guide/browser-extension.md](../docs/guide/browser-extension.md).

| Directory | Browser | Status |
|---|---|---|
| `chrome/` | Chrome and other Chromium browsers (Manifest V3) | Available |
| — | Safari | Planned |
| — | Firefox | Planned |

## Chrome

Plain JavaScript. There is no build step and there are no dependencies.

Load it from `chrome://extensions` with **Developer mode** on and **Load unpacked**, choosing `extensions/chrome`. The `key` in `manifest.json` fixes the extension's ID, so its origin is the same on every machine:

```
chrome-extension://hlcggogfpdopnijnihhicenkejbgingf
```

That origin must be in the daemon's `browser.extension_origins`. `config.dev.yaml` already lists it. The private half of the key was discarded: the key exists only to pin the ID of an unpacked or zipped extension. A Chrome Web Store listing gets its own key and a different ID, and the `key` field must be removed from the manifest before an upload.

```sh
make extension-test   # unit tests (Node's built-in test runner)
make extension-zip    # dist/dotvault-chrome-<version>.zip
```

### Layout

| File | Purpose |
|---|---|
| `background.js` | Service worker. The only part that talks to the daemon or to a page |
| `lib/api.js` | Daemon client: the four `/api/v1/browser/` endpoints, and the address setting |
| `lib/fields.js` | The two functions injected into a page: fill a login form, read one |
| `popup.*` | Toolbar popup: list, fill, save |
| `options.*` | Settings: the daemon address |

### Rules to keep

- The extension calls only `/api/v1/browser/`. It must never call `/api/v1/token`.
- A stored password goes from the daemon to the service worker to the page. It does not pass through the popup.
- The site a login is requested for comes from the browser's record of the tab (`chrome.tabs.get`), never from the page.
- The functions in `lib/fields.js` are injected by source text, so each must be self-contained.
- `cmd/dotvault/extension_test.go` pins the manifest's permissions and the documented ID. Change them on purpose.
