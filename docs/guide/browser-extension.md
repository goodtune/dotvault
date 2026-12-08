# Browser Extension

The dotvault browser extension fills and saves website logins from your own dotvault key space. It talks only to the dotvault daemon on your machine. The daemon reads and writes the logins in Vault for it, and the extension never receives a Vault token.

The extension is available for Chrome and other Chromium browsers (Edge, Brave, Vivaldi). Safari and Firefox versions are planned.

## How it works

A login is an ordinary secret in one folder of your key space, by default `logins/`. It has the fields `username` and `password`, and a `url` field that shows which site it was saved for. Saving a login changes the username and password and leaves every other field as it was, including a `url` that is already there. If dotvault cannot finish saving a new login (see the policy below), the extension reports an error, the login is not offered, and the secret keeps a `dotvault_pending_site` field. After the cause is fixed, save the same username for the same site again: dotvault completes that secret and removes the field. The website that dotvault matches on is stored on the secret itself as KVv2 custom metadata (`dotvault.url`), so a login saved on one machine is offered on every machine where you run dotvault.

When you open the extension on a page, it asks the daemon which logins belong to that site and lists them by username. When you choose one, the daemon returns the credentials and the extension types them into the page. Nothing is filled until you choose a login.

## Set up the daemon

The extension needs the daemon's web listener, and the daemon must be told which extension to admit. Add a `browser` section to the dotvault configuration and restart the daemon:

```yaml
web:
  enabled: true
  listen: "127.0.0.1:9000"

browser:
  enabled: true
  extension_origins:
    - chrome-extension://hlcggogfpdopnijnihhicenkejbgingf
```

`chrome-extension://hlcggogfpdopnijnihhicenkejbgingf` is the origin of the extension when you load it from this repository or from a release zip. The extension's Settings page also shows its origin, so you can copy it from there.

The Vault token that dotvault uses needs these capabilities, in addition to the ones it already has on your secrets:

```hcl
path "kv/metadata/users/{{identity.entity.aliases.<MOUNT_ACCESSOR>.name}}/logins/*" {
  capabilities = ["read", "list", "patch"]
}
```

`read` and `list` let the daemon find the logins for a site. `patch` lets it record the site when you save a login. See [KV Engine & Policies](../vault/policies.md).

See the [config reference](../configuration/config-reference.md#browser-section) for every field.

## Install the extension

1. Download `dotvault-chrome-<version>.zip` from the [release page](https://github.com/goodtune/dotvault/releases) and unpack it, or use the `extensions/chrome` directory of a checkout. Releases before the one that introduced the extension do not have the zip.
2. Open `chrome://extensions`.
3. Turn on **Developer mode**.
4. Select **Load unpacked** and choose the unpacked directory.
5. Pin the dotvault button to the toolbar.

If the daemon does not listen on `127.0.0.1:9000`, open the extension's **Settings** and enter its address. The address must be on this machine.

## Fill a login

1. Open the page with the sign-in form.
2. Select the dotvault toolbar button.
3. Select the login to use.

The extension types the username and password into the form. It does not submit the form.

Some sites ask for the username first and the password on the next step. On those sites the extension fills the username and tells you. Open it again on the password step.

## Save a login

1. Type the username and password into the page's form. This step is optional: it lets the extension copy them.
2. Select the dotvault toolbar button.
3. Select **Save a login for this site…**
4. Check the username and password, then select **Save**.

If the site already has a login with that username, dotvault updates its password. If not, dotvault creates a new login. The first login for a site is named after its host (`logins/github.com`). More accounts on the same site get a number (`logins/github.com-2`).

You can also manage logins with `dotvault kv`, the web UI or the filesystem mount, because they are ordinary secrets. dotvault never takes over a secret that is not a login: if the name it would use for a new login is already in use by something else, it uses the next name and leaves the existing secret unchanged. To make a secret that you created by hand appear in the extension, set its site:

```sh
vault kv metadata patch -custom-metadata=dotvault.url=https://example.com kv/users/<you>/logins/example.com
```

## What the extension can and cannot do

- **A login is filled only on its own site.** A site is the scheme, host and port together: `https://example.com`, `https://accounts.example.com` and `http://example.com` are three different sites. The daemon makes this check, not the extension, and the extension checks the page again at the moment it types.
- **Only the extensions you list are admitted.** The daemon answers the login endpoints only for an origin in `browser.extension_origins`. A web page cannot send that origin, and a web page that tries is refused.
- **The extension reads a page only when you open it there.** It has no standing access to the sites you visit. It can reach the dotvault daemon on this machine, and the tab you opened it on.
- **The extension does not hold a Vault token** and cannot read secrets outside the logins folder.
- **Frames are not filled.** If a sign-in form is inside a frame from another site, the extension reports that it found no form.

Any program that runs as you on this machine can already read your secrets through dotvault. The extension does not change that. The `browser` section controls what your browser can do, not what local programs can do.

## Troubleshooting

| The extension says | Cause | What to do |
|---|---|---|
| Can't reach dotvault | Nothing answers at the address | Start the daemon with `web.enabled`, or correct the address in Settings |
| Browser logins are turned off | `browser.enabled` is not set | Set it and restart the daemon |
| dotvault has not admitted this extension | The extension's origin is not in `browser.extension_origins` | Add the origin shown in Settings and restart the daemon |
| dotvault is not signed in | The daemon has no valid Vault token | Select **Open dotvault** and sign in |
| No login form found on this page | No visible password or username field in the page itself | Fill the form by hand; the form may be inside a frame |
| A login you saved is not listed | The daemon cannot read the secret's metadata, or the site differs | Check the policy above. Check that the page's scheme, host and port match the login's `dotvault.url` |

The daemon log records each fill and save with the login's name and the site's host. It does not record usernames, passwords or full URLs.
