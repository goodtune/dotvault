# Sync Rules

Rules define the mapping between Vault secrets and local files. Each rule specifies which secret to read, where to write it, and how to format and merge the data.

## Rule structure

```yaml
rules:
  - name: gh                              # unique identifier
    vault_key: "gh"                        # key under user's Vault path
    target:
      path: "~/.config/gh/hosts.yml"       # local file (~ is expanded)
      format: yaml                         # output format
      template: |                          # optional Go template
        github.com:
          oauth_token: "{{ .oauth_token }}"
```

| Field | Required | Description |
|-------|----------|-------------|
| `name` | yes | Unique rule identifier, used in status output and state tracking |
| `vault_key` | no | Secret key under the user's Vault path. Omit it for a [keyless rule](#rules-without-a-vault-key) that manages a file with no Vault content |
| `target.path` | yes | Local file path (`~` is expanded to the user's home directory) |
| `target.format` | yes | Output format: `yaml`, `json`, `ini`, `toml`, `text`, `netrc`, or `ssh_config` |
| `target.template` | conditional | Go template to reshape secret data before writing. Required when `vault_key` is omitted (a keyless rule has no secret data to fall back on) |
| `target.delete_nulls` | no | Default `false`. Treat a `null` in the rendered template as a tombstone that **removes** the key from the target file. See [Removing a field](#removing-a-field). `json` and `yaml` only |

## Rules without a Vault key

`vault_key` is optional. A rule that omits it is **keyless**: dotvault never contacts Vault for that rule, renders its template with an empty data context, and writes the result like any other rule. This is the natural shape for a file that has no secrets in it at all — the motivating case is an `~/.ssh/config` whose only dynamic part is the OS username:

```yaml
rules:
  - name: dotvault-forward
    target:
      path: "~/.ssh/config"
      format: ssh_config
      template: |
        Host *
            User {{ username }}
            RemoteForward /home/{{ username }}/.ssh/dotvault.sock 127.0.0.1:8200
```

Because the rule has no `vault_key`, the `{{ .field }}` dot context is empty — a template that references a secret field would render `<no value>`. The [`username` function](templates.md#template-functions) still resolves, because it is a template function rather than a context field, so per-user paths work without any Vault data. A keyless rule therefore **must** carry a `target.template`: without secret data and without a template there is nothing to write, and config load rejects it.

One behaviour change for existing deployments: a keyless rule is now synced **before the daemon authenticates**, as soon as `dotvault run` has its listeners up — so the files these rules manage are written on a host that has not yet obtained a Vault token, where previously they waited for one. It needs no token, so it does not wait for one, and that matters most on exactly the host in the example above: the `RemoteForward` the rule writes is what creates the socket the daemon then borrows its token over, and a daemon that idles waiting for a token (headless with nothing to borrow yet, `borrow_only` with the forward not up, or web mode with nobody at the browser) would otherwise never write it. The same pass runs ahead of the first-run enrolment wizard, which blocks the first full sync even on a host that authenticated normally.

Nothing else about the rule changes: the file is written with the same 0600 permissions and the same merge, the rules are synced again in the first full cycle (where the usual skip logic makes that a no-op unless something changed), and a rule that fails is logged and skipped rather than holding up startup. `dotvault sync` is unaffected — the one-shot command still authenticates first and syncs every rule together.

Everything else about a rule is identical whether or not it has a key: the same formats and surgical merges apply, the same skip logic runs (a keyless rule has no secret version, so its render fingerprint and the on-disk file checksum decide when to re-sync), and the section round-trips through YAML, `.reg`, and the Windows registry unchanged. Add a `vault_key` back the moment a template needs secret fields — the two modes are the same rule type.

## How sync works

For each rule, on every sync cycle:

1. **Read** the secret from Vault at `{kv_mount}/data/{user_prefix}{username}/{vault_key}` (skipped for a [keyless rule](#rules-without-a-vault-key), which uses an empty data context)
2. **Skip** if the rule's render-affecting definition is unchanged AND the target file checksum is unchanged AND (for a keyed rule) the Vault secret version is unchanged
3. **Render** the template (if present) with the Vault data map as the dot context (empty for a keyless rule; `{{ username }}` still resolves)
4. **Parse** the rendered output through the format handler
5. **Read** the existing target file (a missing file is treated as empty, not an error)
6. **Merge** the incoming data into the existing file content
7. **Write** atomically (temp file with correct permissions, then rename)
8. **Update** state (version, timestamp, SHA-256 checksum)

Rules are isolated from each other — one rule failing does not block others.

## Merge behaviour by format

Each format has a merge strategy appropriate to its structure:

| Format | Merge strategy |
|--------|---------------|
| **YAML** | Deep merge of mapping nodes; existing keys not in incoming data are preserved |
| **JSON** | Recursive map merge; arrays are replaced wholesale |
| **INI** | Section + key merge; supports flat files (default section) |
| **TOML** | Recursive merge; supports tables, inline tables, and dotted keys |
| **Text** | Full replacement (no merge) — for private keys, certificates, etc. |
| **Netrc** | Per-entry merge by machine name; the default entry is skipped |
| **ssh_config** | Surgical directive-level merge within each `Host`/`Match` section; comments, blank lines, and unmanaged directives are preserved verbatim |

The key insight is that for structured formats (YAML, JSON, INI, TOML, netrc, ssh_config), dotvault only touches the keys it manages. A user's other settings in the same file are preserved.

### TOML files damaged by doubled backslashes

Versions of dotvault up to 0.40.2 doubled every backslash in a double-quoted TOML key each time they rewrote the file. A key such as `[projects."d:\\repos\\foobar"]` became `[projects."d:\\\\repos\\\\foobar"]`, then doubled again on the next sync. Codex keeps its trusted folders as keys of this form, so on Windows a managed `~/.codex/config.toml` (`%USERPROFILE%\.codex\config.toml`) could grow until Codex no longer started.

Later versions keep a key's meaning across a rewrite: the key they write names the same thing as the key they read. The spelling can still change, because dotvault writes every quoted key in one form. A single-quoted key such as `'d:\repos'` is written as `"d:\\repos"`, and an escape such as `\u00e9` is written as the character it stands for.

These versions do not repair a file that is already damaged. The doubled keys stop growing, but they stay in the file, and a doubled table can be the only copy of a project's settings. This is likely if the application stopped starting before it could create the correct table again. To clean up:

1. Stop the application that owns the file.
2. Make a backup copy of the file.
3. For each path that has damaged tables, look for a table with the correct key.
    - If there is one, compare it with each damaged table. Copy any setting that only a damaged table has into the correct table, then delete the damaged tables.
    - If there is none, keep one damaged table and change its key to the correct path. Its settings are kept. If the path has more than one damaged table, copy any setting that only the others have into that table first, then delete the others, so that the path ends with exactly one table.
4. Start the application again.

To tell a correct key from a damaged one, compare it with the real path. In a double-quoted key, each backslash of the path is written twice: `d:\repos\foobar` is `[projects."d:\\repos\\foobar"]`, and a network path `\\server\share` is `[projects."\\\\server\\share"]`. In a single-quoted key, each backslash is written once: `[projects.'d:\repos\foobar']`. A damaged key has more backslashes than that.

### ssh_config

The `ssh_config` format manages an OpenSSH client configuration file (typically `~/.ssh/config`) as documented in `ssh_config(5)`. It is **template-only** — there is no natural mapping from raw Vault key/value pairs to ssh directives, so a rule using this format must supply a `target.template` (a rule without one fails at sync time with a clear error).

The merge is surgical at the directive level. Directives are grouped into the sections introduced by `Host` and `Match` lines (directives before the first such line form an implicit *global* section that applies to every host). Sections are matched by their criteria line (`Host *`, `Match host *.internal user deploy`, …), and within a matched section dotvault updates only the directives the template names, leaving every comment, blank line, and unmanaged directive exactly where it was. A section the template introduces but the file lacks is appended whole.

Most keywords are single-valued — a second occurrence replaces the first. Keywords that legitimately repeat (`IdentityFile`, `CertificateFile`, `LocalForward`, `RemoteForward`, `DynamicForward`, `SendEnv`, `SetEnv`, `Include`, `PermitRemoteOpen`) accumulate instead: each entry is keyed by a discriminator drawn from its arguments — the listen spec for a forward, the path for an `IdentityFile`, the variable name for a `SetEnv` — so re-syncing the same logical entry updates it in place while distinct entries coexist.

> **The discriminator is the directive's identity — keep it stable.** For a repeatable keyword, the discriminator (a forward's listen spec, an `IdentityFile` path, a `SetEnv` variable name) is what decides *update-in-place* versus *add-a-new-line*. This is deliberate: it lets dotvault's managed forwards coexist with ones you hand-add. The trade-off is that **changing the discriminator itself cannot be expressed as a rewrite.** If a sync renders a `RemoteForward` whose listen spec differs from one already in the section — even by a single character — dotvault treats it as a *new* forward, appends it, and leaves the old line orphaned (it has no way to know the two are "the same" forward with a changed path). The fix is the same as for any unmanaged content dotvault didn't write: remove the stale line by hand once. To avoid it, design the template so the discriminator never changes — interpolate only the *target* of a forward, not its listen spec, and where the listen path must contain the username use the stable `{{ username }}` function (a path that was previously rendered with an empty or different value will not match and will orphan). The same applies to the other repeatable keywords: re-pointing an `IdentityFile` to a new path, or renaming a `SetEnv` variable, adds rather than replaces.

The motivating use case is a predictable `RemoteForward` that exposes the local dotvault (Vault) endpoint on a remote host through a stable per-user socket — one half of a dotvault-to-dotvault information-sharing setup. A template such as:

```
Host *
    User {{ username }}
    RemoteForward /home/{{ username }}/.ssh/dotvault.sock 127.0.0.1:8200
```

keeps the `User` and the `RemoteForward` listen path stable across syncs (the `username` function resolves to the OS account dotvault runs as), so the forward is updated in place rather than duplicated each cycle. See [Templates](templates.md#template-functions) for the `username` function.

> **One workstation only.** The socket path here is shared, so with more than one workstation forwarding to the same remote the last forward to connect wins it and the others are silently unbound. Prefer the [daemon-managed forwards](../guide/ssh-forwards.md) (`dotvault ssh add`), which bind a per-workstation `~/.ssh/dotvault.<host>.sock` that the borrower's default `token_socket` glob finds.

> **Ordering note.** ssh_config takes the *first* obtained value for each parameter. Directives placed in the global section (no `Host` block) sit at the top of the file and therefore win over any host-specific value below them — keep that in mind when choosing whether a template targets the global section or a specific `Host`/`Match` block.

## Removing a field

The merge is additive: a rule writes the keys it manages and preserves everything else. That is the right default, but it means there is no way to *retire* a key. If a secret you used to publish into a file is no longer needed — say you have moved a client from a static credential to one it fetches dynamically through the Client API — writing nothing leaves the old value in the file, and deleting the rule stops managing the file altogether, which also leaves it there. Either way the credential stays on disk.

`target.delete_nulls` closes that off. With it set, a `null` in the rendered template is a tombstone rather than a value: the matching object key is deleted from the target file, the equivalent of `del(.KEY_I_USED_TO_FILL)` in `jq`.

```yaml
rules:
  - name: app
    vault_key: "app"
    target:
      path: "~/.config/app/config.json"
      format: json
      delete_nulls: true
      template: |
        {
          "token": "{{ .token }}",
          "KEY_I_USED_TO_FILL": null
        }
```

On the next sync the file keeps its `token`, keeps anything else the user put there by hand, and loses `KEY_I_USED_TO_FILL` entirely.

Deleting a key that is not there is a no-op, so a tombstone is safe to leave in the template permanently — which is what you want, since removing it would only mean the key comes back if anything ever re-adds it. It also costs nothing on subsequent syncs: the file stops changing once the key is gone.

### Why it is opt-in

`delete_nulls` defaults to `false` and has to be named on each rule that wants it, because a `null` is easy to render by accident. In YAML especially:

```yaml
password: {{ .password }}
```

over an empty or missing value renders `password:`, which parses as a null. Under always-on deletion that would silently delete a live credential instead of writing an empty one. Requiring the opt-in keeps that failure mode off every rule that has not asked for it.

The opt-in is per **rule**, not per key, so it does not make that hazard go away inside a rule that has enabled it — every null the template renders is a tombstone, including one you did not mean. Quote any value you do not want tombstoned:

```yaml
password: "{{ .password }}"
```

An empty substitution then renders `password: ""`, an empty string rather than a null. Keeping `delete_nulls` rules small and templating them explicitly is the practical discipline.

All three YAML spellings of null — `key: null`, `key: ~`, and a bare `key:` — are tombstones when the flag is on.

### What a tombstone does and does not reach

Tombstones delete **object/mapping keys**. Arrays and sequences are replaced wholesale by the merge rather than merged into, so there is nothing inside one for a tombstone to remove: a `null` inside an array element is written as a value, identically under `json` and `yaml`.

For `yaml` specifically, dotvault **refuses the merge** — failing the rule with an error rather than writing the file — when the target document uses an **anchor, an alias, or a merge key (`<<`)** and the template renders a tombstone. None of those can be resolved by matching a key name: a key supplied through `<<: *base` is not written literally, so deleting it would report success while the value stayed in effect; and removing a pair that carries an anchor referenced elsewhere would strand a dangling alias and corrupt the file. Refusing loudly is the only outcome consistent with the guarantee the flag exists to give. A rule with the flag on whose template renders no null is unaffected and keeps working on such a file.

Duplicate keys are all removed, not just the first — YAML permits them and most consumers read the last occurrence, so stopping at the first match would leave the value that actually gets used.

Deleting the last key of a mapping leaves an empty mapping, which YAML renders as `{}`.

If a rule has no `target.template`, the secret's own fields are the incoming document, so a Vault field whose value is `null` acts as a tombstone too.

### Supported formats

`delete_nulls` is accepted for `json` and `yaml` only. Those are the two formats whose syntax has a null literal a template can render. The rest have no way to express one: TOML has no null in the spec, INI values are strings (`key =` is an empty string, not an absent one), `text` is a whole-file overwrite with no keys at all, and `netrc` and `ssh_config` are line-oriented directive formats.

Setting `delete_nulls: true` on any of those is a **config error** at load time, naming the rule and the format. It is rejected rather than ignored on purpose: a flag that silently did nothing would leave you believing a credential had been removed while it sat in the file untouched — precisely the outcome the feature exists to prevent. Removal for those formats needs a different mechanism and is not yet designed.

The same reasoning applies on Windows: a `TargetDeleteNulls` policy value of the wrong registry type makes the daemon refuse to start rather than read it as disabled. See [Group Policy](../admin/windows-gpo.md#rules-rulename-subkeys).

## File permissions

All managed files are written with `0600` permissions (owner read/write only). Parent directories are created with `0755` if they don't exist.

All writes are atomic: dotvault writes to a temporary file with the target permissions and then renames it into place, so the target file is never in a partially-written state.

## State tracking

Sync state is persisted to `{cache_dir}/state.json` and tracks per-rule:

- Vault secret version number
- Last synced timestamp
- SHA-256 checksum of the target file

This allows dotvault to efficiently skip unchanged secrets and detect external modifications to target files.
