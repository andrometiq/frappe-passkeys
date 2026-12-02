# Install, upgrade, uninstall

This is the self-hoster guide to getting the `passkeys` app onto a Frappe bench,
keeping it current, and removing it safely. Configuration of the login modes
themselves is in [`configuration.md`](configuration.md).

## Supported versions

| Frappe | Supported | Branch |
|---|---|---|
| **v15** | **v15.108.0 and newer** | Use `version-15`. |
| **v16** | **v16.18.3 and newer** | Use `version-16`. |
| **develop** | Integration target | Pre-release, for unreleased Frappe; not for production. |

The app pins `webauthn==2.8.0`, the version CI tests on every Frappe line; changing that
authentication-critical dependency requires the full resolver and ceremony matrix. Python
`>=3.10,<3.15` is required.

Each branch's `pyproject.toml` declares its Frappe range (`version-15`: `>=15.108.0,<16.0.0`;
`version-16`: `>=16.18.3,<17.0.0`). Bench only warns about that range, so installing refuses a
Frappe below the floor of its line. CI runs against a reviewed, pinned Frappe commit for each line.

## Install

```bash
# Pick the branch that matches your Frappe version: version-15, version-16, or develop
bench get-app --branch version-16 https://github.com/Andrometiq/frappe-passkeys
bench --site <site> install-app passkeys
```

`bench get-app` fetches the app and installs its Python requirements (the
`webauthn` wheel). If the wheel is missing later — for example after a manual
checkout — run `bench setup requirements` for the app before enabling any mode;
the Passkey Settings validator checks package presence on enabled settings saves. When either
login mode changes from off to on, it also verifies that the ceremony engine imports successfully
in a bounded child process. The probe runs a fixed import with the bench's own Python interpreter,
no request-derived arguments and no shell. A failure refuses the save; crypto is never loaded
into the serving worker by this check. Ordinary saves of already-enabled
modes and mode disabling do not launch the probe. This is an enablement-time check, not ongoing
dependency or worker-health monitoring.

**Installing is not enabling.** `install-app` creates the DocTypes and the
`Passkey Settings` single with every login mode **off**. Nothing about
authentication changes until you enable a mode in Passkey Settings — see the
[Quickstart](quickstart.md).

### The `before_install` guard

`before_install` (`passkeys/install.py`) refuses the install in two cases: a Frappe below the floor
of its line (see [Supported versions](#supported-versions)), and a Frappe that ships its own passkey
module. It runs before install so a refusal leaves **zero** site state.

- **Version floor.** A Frappe below v15.108.0 (v15) or v16.18.3 (v16) is refused.

- **Native-module refusal.** If the Frappe tree contains a `frappe.passkey` module, the install aborts
  with:

  > This Frappe installation serves passkeys natively (frappe.passkey). The
  > passkeys app is an upgrade vehicle for sites that predate the native
  > implementation — it cannot be freshly installed on top of it.

  Module presence prevents two fresh authorities from being installed together, but it does **not**
  prove that core implements this app's runtime handover contract. For an already-installed app to
  become dormant safely, `frappe.passkey` must also define the exact marker
  `FRAPPE_PASSKEYS_APP_HANDOVER = "frappe-passkeys-app-handover-v1"`. Without that marker, the app
  stays active. Frappe core has not adopted the app; [`upstream/`](upstream/) holds the proposal
  and validation checklist for a future migration.

## Site configuration, reverse proxy, RP-ID and origin

A passkey is bound to a **Relying Party ID (RP ID)** — a bare host name — and to
a set of exact **origins**. Passkey Settings checks them on every save while a mode is on, and the
app resolves them again on every ceremony from the saved settings and the site's current
`host_name`; it never derives them from the live `Host` or `X-Forwarded-*` request headers. With
Passkey RP ID blank, changing `host_name` to another host changes the RP ID at once, without a
settings save: every existing passkey stops working, and until users add new ones the passkey second
factor and Passkey-only sign-in no longer apply to them. Follow the host-change steps in
[operations](operations.md#changing-the-rp-id-or-moving-domains) first. Two consequences for
deployment:

- **`host_name` must be set in site config** (or set Passkey RP ID explicitly).
  When Passkey RP ID is left blank, the default RP ID is the **exact host** of
  the site's configured `host_name` (for example `app.example.com`) — never a
  parent/registrable domain. If neither `host_name` nor Passkey RP ID resolves,
  enabling a mode fails validation. On multi-tenant shared-suffix hosting, the
  per-site host is the RP ID; it is never the shared base domain.
  Set `host_name` to the site's `https://` address: scheme, host and optional port, with no path
  (one trailing slash is fine). An IP address other than 127.0.0.1 gives no RP ID. An `http://`
  `host_name` inside the RP ID makes every Passkey Settings save with a login mode on fail, even
  with the https origin listed under Passkey Origins.

- **The public host the browser sees must match the RP ID and origins.** Behind
  a reverse proxy or load balancer:
  - Terminate TLS at, and serve from, the public host that equals the RP ID.
    Passkeys require **HTTPS**; `http://` origins are rejected except
    `http://localhost` and `http://127.0.0.1` while `developer_mode` is on.
  - Ensure the browser reaches the site on exactly that host. The exact origin parsed from a
    compatible `host_name` is trusted automatically. **The RP ID never creates an implicit
    `https://<rp_id>` origin.** Add every other exact origin (including
    explicit ports, one per line) in Passkey Settings → Passkey Origins. The resolved set must not
    be empty. Every
    listed origin's host must equal the RP ID or be a subdomain of it — an
    out-of-scope origin passes every server check and then dies client-side with
    a permanent browser `SecurityError`, so the settings validator refuses it.
  - Serving the same site under multiple unrelated domains needs Related Origin
    Requests, which this version does not implement.
  - Pass the real client address as the only `X-Forwarded-For` value, as bench's own nginx does.
    Guest passkey endpoints are limited per client address, taken from that header; see
    [What the app trusts](security.md#what-the-app-trusts).

If a request arrives on a host that is not among the configured origins, the
begin ceremony fails closed and writes a warning to `logs/passkeys.log`,
`request host not in configured origins: …`, naming the request origin (cut to 200 characters) and
the configured list. It is not an Error Log row: a guest can send that request as often as the rate
limit allows. The Passkey Settings page shows a red mismatch banner when you open it from an
address that isn't a configured origin. See
[`operations.md`](operations.md) for the host-change playbook.

### Password-manager discovery (`/.well-known/passkey-endpoints`)

Password managers read `https://<RP ID>/.well-known/passkey-endpoints` to send a user
straight to the site's passkey page. The app generates that document, following the W3C
[Passkey Endpoints](https://www.w3.org/TR/passkey-endpoints/) Working Draft of 14 January 2026
(a draft, so the format can still change):

```json
{ "enroll": "https://erp.example.com/passkeys", "manage": "https://erp.example.com/passkeys" }
```

Both URLs are the `/passkeys` page on the `host_name` origin when that is https and inside the RP ID,
otherwise on the first listed https Passkey Origin. They come from that pinned configuration, never from
the request's `Host` or `X-Forwarded-*` headers. While both passkey login modes are off, or no https
origin resolves, the endpoint returns 404. Set `host_name` to the site's https address; without it, the
first listed https origin must be the Frappe site itself, not a separate front end that serves no
`/passkeys` page.

Frappe does not serve this path (version-16 and later reserve `/.well-known/*` outright), so map it
once at the reverse proxy, the same way as the mobile association files
([`mobile-apps.md`](mobile-apps.md), section 2.1):

```nginx
location = /.well-known/passkey-endpoints {
    rewrite ^ /api/method/passkeys.well_known.passkey_endpoints last;
}
```

```caddy
handle /.well-known/passkey-endpoints {
    rewrite * /api/method/passkeys.well_known.passkey_endpoints
    reverse_proxy <frappe-upstream>
}
```

The file must answer on the **RP ID host** itself, over HTTPS on the default port, with `200`,
`Content-Type: application/json` and **no redirect**. If the RP ID is a parent domain (RP ID
`example.com` for a site on `erp.example.com`), serve the path on `example.com`: proxy it to this
site with `X-Frappe-Site-Name: erp.example.com` (nginx `proxy_set_header`), since Frappe picks the
site from that header or the `Host`; or publish a copy of the generated document there (a copy goes
stale if the site address changes). Check with
`curl -s -D - https://<RP ID>/.well-known/passkey-endpoints`. Responses may be cached for one hour.
Let the parent-domain proxy cache them: behind it every request arrives from the proxy's address, so
all password managers share one per-address limit (120 requests a minute).

## Upgrade

Read the release's **Upgrade notes** in [`CHANGELOG.md`](../CHANGELOG.md) first; they list any step
beyond the commands below.

```bash
bench --site <site> backup --with-files
cd apps/passkeys && git pull --ff-only && cd ../..
bench build --app passkeys
bench --site <site> migrate
bench restart
```

Building *before* migrating is deliberate: migrate's cache flush then also picks up
the freshly built asset map. (`bench build`'s own Redis invalidation can fail
silently — if the UI looks stale after an upgrade, run
`bench --site <site> clear-cache && bench --site <site> clear-website-cache`.)

`bench migrate` runs the app's patches and its `after_migrate` hook, which syncs the User-form
passkey section. Enabled modes stay enabled. Patches only carry old values forward (a stored 0 for
Maximum Passkeys per User or Re-authentication Window becomes 10 or 600, the values it already
meant); the release's Upgrade notes list each such change.

## Disable vs uninstall

**Disable** (turn the modes off in Passkey Settings) is the reversible pause:
all passkey UI disappears, the login and second-factor ceremonies refuse, but
every credential row is preserved and the action-confirmation primitive keeps
working. Re-enabling restores the modes. This suspends the site's passkey login
controls; it is not an account-recovery procedure. Use [Desk recovery](recovery.md)
for lockouts, and reserve disabling controls for its warned last resort.

**Uninstall** drops the app's DocTypes and their tables. On its own that would
destroy every stored credential and orphan the passkeys held on users'
authenticators (the server-side public key they matched would be gone). To make
removal recoverable, `before_uninstall` **exports every credential first** (see
"Credential export on uninstall" below), so the passkeys themselves survive an uninstall; settings
and per-user exemptions do not (see **Restore** below). Only uninstall when you mean it.

## Uninstall

```bash
bench --site <site> uninstall-app passkeys
```

`before_uninstall` **blocks** the removal — with a remediation message — in two
lockout cases, so you cannot strand your users by accident:

- **Site-wide password login is disabled and no other method survives.** If
  `disable_user_pass_login` is on and none of Social Login, LDAP, or Login With
  Email Link is enabled, removing passkeys would leave no way in. Enable one of
  those in System Settings first.

- **Passkey-only users exist.** If any user has *Passkey-only sign-in* set on
  their WebAuthn User Handle, they would be locked out. Clear that flag on the
  listed users through their **WebAuthn User Handle** forms in Desk and verify
  their replacement sign-in methods before removal. If a user is locked out,
  follow [account recovery](recovery.md#a-user-lost-their-passkey) first.

Once the guards pass, uninstall also deletes each user's passkey state (prompt history, skips used,
and any exemption from the passkey requirement) and the User-form passkey section, so a later
reinstall is a clean slate. Cached challenge /
grant / sudo state in Redis expires on its own.

### Credential export on uninstall

Because dropping the tables would otherwise destroy every enrolled passkey,
`before_uninstall` first writes **all** `WebAuthn Credential` and `WebAuthn User
Handle` rows to a single JSON file, then prints its path in the uninstall output:

```
passkeys: credentials exported before uninstall -> .../private/files/passkeys-credentials-YYYYMMDD-HHMMSS-<random>.json
passkeys: to restore them after reinstalling, run in `bench --site <site> console`:
passkeys:   from passkeys.install import import_credentials; import_credentials("<path>")
```

- **Where it lands.** The site's private files —
  `sites/<site>/private/files/passkeys-credentials-<timestamp>-<random>.json`. It is not a
  web-served public file, and no File record points at it; the 16 random characters keep its name
  from being guessed from the uninstall time. The export is skipped (no file, nothing printed) when
  both tables are empty.
- **Format and integrity.** The current format is schema version **2**, bound to the originating
  site name and authenticated with **HMAC-SHA256** using a key derived from that site's
  `encryption_key`. It is not portable to another site or to a replacement encryption key. The file
  is written through a same-directory temporary file, `fsync`ed, atomically replaced, and forced to
  mode `0600`. A data-bearing uninstall/export refuses to proceed when the site has no
  `encryption_key`, and verifying an export never creates one; confirm the key exists in
`site_config.json` before enrolling production users.
- **What it contains.** Public-key material and metadata — the credential
  public keys, signature counters, backup flags, labels, transports, AAGUID, and
  the opaque user handles with each user's *Passkey-only sign-in* flag, and the account creation
  time of each user it names, so a restore can tell that account from another account under the
  same name. **No server secret exists in either table**, but labels, user references, and
  authenticator metadata may still be sensitive. Protect and retain the file like the matching
  site backup; the matching `encryption_key` is required to verify it.

**Restore (reinstall on the same site).** The export holds only the WebAuthn Credential and
WebAuthn User Handle rows, and a passkey only works under the RP ID it was created for. Uninstall
also removes every Passkey Settings value and each user's exemption from the passkey requirement,
skips used and prompt history; a reinstall starts from the defaults. Before uninstalling, note every
Passkey Settings value (both login modes, Allow OTP Fallback, Hard-fail on Sign Count Regression,
the passkey requirement and prompt fields, notifications, the Relying Party and Mobile Apps fields)
and which users are exempt. Reinstall the app, restore all of those values in one validated settings
save, then replay the file and grant the exemptions again on each User form:

```bash
bench --site <site> install-app passkeys
bench --site <site> console
>>> import frappe
>>> settings = frappe.get_single("Passkey Settings")
>>> settings.passkey_rp_id = "<the recorded RP ID; blank if it was blank>"
>>> settings.passkey_origins = "<the recorded origins, one per line>"
>>> settings.passkey_app_origins = "<the recorded trusted app origins, if any>"
>>> # ...and every other value you noted. Turn on the mode(s) the site ran before; either
>>> # one lets passkey-only users be imported (without one the restore refuses):
>>> settings.login_with_passkey = <as before>
>>> settings.passkey_as_second_factor = <as before>
>>> settings.save()
>>> frappe.db.commit()
>>> from passkeys.install import import_credentials
>>> import_credentials("sites/<site>/private/files/passkeys-credentials-<timestamp>-<random>.json")
{'credentials_created': 4, 'credentials_skipped': 0, 'credentials_rejected': 0, 'handles_created': 3, 'handles_skipped': 0, 'handles_rejected': 0, 'rejected': []}
```

Turn on the same login mode(s) the site ran before. On a site that used only Passkey as Second
Factor, turning on Login with Passkey here adds passwordless sign-in it never had. The RP ID and origins
are not optional: rows restored under a different RP ID are stale and cannot authenticate there.
A passkey-only handle cannot be restored unless it has a usable credential under the destination
RP; the handle floor fails closed. If a row raises an error (for example the handle floor), the
import restores nothing; fix the configuration and run it again. Rows of a missing or disabled user,
or of a user that is not the account the file was taken from (deleted and created again, or another
account renamed to that name since), are listed under `rejected` while the other rows are restored,
so check `credentials_rejected` and `handles_rejected`. A user restored from Deleted Document is the
same account: it comes back disabled, and once it is enabled again the import gives it its passkeys
back. A user renamed since the export counts as missing and adds a passkey again after the restore.
A file without `user_creation` (every file written by 15.0.10 / 16.0.10 or earlier) has no account
times: for it, only an account created after the export is told apart, so check that no older
account was renamed to a name in that file before importing it. Telling such an account apart
compares the site's local times, so a time-zone change or a clock step between the export and the
account's creation can let that file's rows through for it: check by hand the users created around
the time of the export.
Restoring the original RP/origins makes retained enabled rows usable again. Blank stored RP IDs remain stale; there is no backfill or RP rewrite. By default,
`import_credentials` requires **both passkey tables to be empty**. This makes an
accidental import into a live credential set fail before merging anything. `allow_existing=True` is
an explicit, operator-reviewed merge mode, not an idempotency convenience: inspect handle ownership
and credential conflicts before using it. Matching rows are skipped, inconsistent or disabled-user
rows are rejected and reported, and valid rows may still be imported. Signature counters are
restored verbatim (never reset to zero), and credentials are restored before handles. On a clean,
same-site restore under the original RP ID, authenticators users still hold continue to match the
restored public keys.

**Possible core-handoff input.** The export can be a migration input if Frappe core implements an
importer for it; the app yields to a native implementation only once that implementation
advertises the exact handover marker.
