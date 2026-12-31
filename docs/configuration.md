# Configuration — Passkey Settings

All settings are on one form: in Desk, search for **Passkey Settings**. Turning passkeys on for the
first time? Follow the [Quickstart](quickstart.md). Words such as *RP ID* and *stale* are in the
[Glossary](glossary.md).

## Login Modes

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Login with Passkey** (`login_with_passkey`) | Off | Master switch for passwordless first-factor login and all of its login-page UI. Turning it **on** puts the passkey button and conditional-UI autofill on the login page and activates `begin_login` / `verify_login`. Turning it **off** removes the UI and refuses those ceremonies (existing credential rows are kept). It cannot be turned off if that would leave no passkey-capable mode enabled while any user has *Passkey-only sign-in* on (see the matrix below). |
| **Passkey as Second Factor** (`passkey_as_second_factor`) | Off | Adds a passkey step-up after a correct password. **Requires core Two Factor Authentication to stay on** — enabling this is refused if System Settings → *Enable Two Factor Auth* is off, and the form's warning links to System Settings (see "Two-factor floor" below). Off by default. |
| **Allow OTP Fallback for Passkey Second Factor** (`passkey_2fa_allow_otp_fallback`) | On | When on, a passkey holder whose roles have two-factor authentication on can choose **Use a verification code instead** at the passkey step and finish with core's code; one whose roles don't has no code option. Turning it **off** removes the downgrade path for passkey holders — a lost authenticator then needs admin recovery. This is enforced server-side, not just in the UI: `fallback_to_otp` re-checks the live setting, and final session minting re-checks that core 2FA still covers the user before consuming the one-time marker. Shown only while **Passkey as Second Factor** is on. |

A passkey sign-in proves which user is signing in and nothing more: roles, permissions and user
type still come from that user's **User** record, as after any other sign-in. This holds on LDAP and
social-login sites too. The passkey signs in the Frappe user it was enrolled for without contacting
the directory or the provider, so it does not sync roles from them, and an account disabled only
there can still sign in with a passkey until its Frappe **User** is disabled.

## Relying Party

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Passkey RP ID** (`passkey_rp_id`) | *blank ⇒ resolved from `host_name`* | Leave it blank unless people sign in at more than one address under one domain. The bare host name a passkey is bound to: no scheme, port, path, wildcard or IP address (`127.0.0.1` aside); an international domain may be typed in its own letters or in its `xn--` form, except that one with `ß`, a final `ς` or a zero-width non-joiner or joiner (U+200C, U+200D) must be typed in its `xn--` form, because the server's encoding would turn it into another domain (`faß.de` into `fass.de`); a capital `Σ` counts as `σ`, as in a browser. Blank means "use the exact host of the site's `host_name`". A stored RP ID that breaks this rule (saved before an upgrade, say) isn't used: passkeys are off until it is fixed, and while a login mode is on every save is refused until then. Off pauses the passkey requirement and the second-factor and passkey-only checks, so those users sign in with their password ([security model](security.md#what-the-app-enforces)). Changing it makes passkeys for the previous RP stale until it is changed back; retained enabled rows work again on revert. The confirmation previews enabled passkeys/users that stop or start working. Widening to a parent RP still requires new passkeys. See [domain moves](operations.md#changing-the-rp-id-or-moving-domains). |
| **Passkey Origins** (`passkey_origins`) | *blank ⇒ no additional origins* | Leave blank for a one-address site. Otherwise the other addresses people sign in at: exact web origins, one per line; explicit ports are allowed. Each host must be a host name, as for the RP ID. The exact origin from `host_name` is included automatically only when its host equals the RP ID or is a subdomain of it. The RP ID never implies trust in `https://<rp_id>`. Enabling a login mode is refused when the resolved web-origin set is empty. Each origin must be HTTPS (`http://localhost` and `http://127.0.0.1` are allowed only under `developer_mode`) and within RP-ID scope; a sign-in ignores a stored line that fails these checks. With a login mode on, every save checks them, so such a line (a `*` host, say) must be fixed or removed before a save goes through; if it was the only web origin, web sign-in has no passkey path until then. With no valid Trusted App Origin, passkeys are off, as for a refused RP ID; with one, only the app can use passkeys, and the passkey requirement and the second-factor and passkey-only checks still apply, so people who have a passkey can't finish a web sign-in. With both login modes off, a save checks the origins only when an RP setting changes, so a stored origin never blocks turning passkeys off. |

For example, `host_name = https://login.example.com` and RP ID `example.com` trusts
`https://login.example.com`; it does **not** also trust `https://example.com`. Add the apex origin
explicitly only if the site or an iOS app genuinely uses it. The read-only **Resolved
Configuration** panel shows the RP ID and origins the server uses for the saved settings (while you
edit an RP field, the values as typed), plus any refusal of the typed RP ID or origins, and the
count of stale passkeys with **Remove stale passkeys**. Changing the RP ID opens a separate
confirmation, **Change the RP ID?**, that counts the passkeys that stop or start working. The System Manager Desk alert distinguishes
no working path, an app-only path, and web access at other configured origins. It uses configured
`host_name`, not the request Host header.

Enabling either authentication mode also uses the site's `encryption_key`: second-factor ceremonies
bind password-hash versions with it, and lifecycle exports use it for integrity. When
`site_config.json` has no key, Frappe core's `get_encryption_key()` creates and saves one on save, as
it does for any encrypted field. An entry that is present but empty is refused. Back the key up
separately before enrolling production users, and restore the original key (not a new one) when
recovering existing encrypted data or a credential export.

## Mobile Apps

If a native iOS / Android app should share the site's passkeys, the **Mobile
Apps** section at the bottom of the Relying Party tab configures the trusted native
origins and the two well-known association files. The full setup, including how to obtain the
Android signing-certificate fingerprint and how the association files are served, is in
[`mobile-apps.md`](mobile-apps.md). Leave these fields blank for a web-only site; the section
stays folded until one of them is set.

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Allow Native App (Token) Passkeys** (`passkey_allow_native_app_tokens`) | Off | On: a native app's OAuth bearer token may add, list, rename and remove its own user's passkeys ([mobile-apps.md](mobile-apps.md#native-apps-that-use-oauth-tokens)). API keys stay refused. A token with no confirmation window can add only a first passkey, as an email-link or social sign-in can ([security.md](security.md#api-keys-and-oauth-tokens)). With **Login with Passkey** also on, it enables the `passkeys.api.native` Python sign-in API for an app that issues its own tokens. Off: every token call gets `BrowserSessionRequired` and the Python API raises `AuthenticationError`. |
| **Trusted App Origins** (`passkey_app_origins`) | *blank* | Android app origins, one per line, as `android:apk-key-hash:<hash>`: the unpadded base64url SHA-256 of Google's Play app-signing certificate, not the upload key. Passkey ceremonies from a listed app are accepted. Anything else is refused on save, including web URLs and iOS entries: iOS needs no entry here; put the exact HTTPS origin the iOS app asserts under **Passkey Origins**. |
| **Android Package Name** (`passkey_android_package_name`) | *blank* | The application id (for example `com.example.app`) in the served `/.well-known/assetlinks.json` (the app serves it at `/api/method/passkeys.well_known.assetlinks`; map the well-known path there at the reverse proxy, [mobile apps](mobile-apps.md) section 2.1). That file is served only when this and the fingerprints below are both set; otherwise it returns 404. |
| **Android Signing Certificate SHA-256 Fingerprints** (`passkey_android_cert_fingerprints`) | *blank* | The app's signing-certificate fingerprints for `assetlinks.json`, one per line: 64 hex characters, colons optional. Use Google's Play app-signing certificate, and during rollout the upload key too. Saving refuses a line that is not a SHA-256 fingerprint. |
| **iOS Team ID** (`passkey_ios_team_id`) | *blank* | The Apple Team ID (App ID Prefix, 10 uppercase letters or digits) in the served `/.well-known/apple-app-site-association` (the app serves it at `/api/method/passkeys.well_known.apple_app_site_association`; map the well-known path there at the reverse proxy, [mobile apps](mobile-apps.md) section 2.1). |
| **iOS Bundle ID** (`passkey_ios_bundle_id`) | *blank* | The app's bundle identifier (reverse-DNS, for example `com.example.app`). `apple-app-site-association` is served only when this and the Team ID are both set; otherwise it returns 404. |

## Enrollment

**Always require a passkey from System Managers** and **Also require a passkey from** decide
who must enroll after they sign in. That prompt is a post-login interstitial: the session already
exists, so it raises friction toward enrollment and is never a server-side login block. Phone / QR
enrollment is always offered; a device counts as capable when it has a platform authenticator or a
cross-device option ([which devices support passkeys](https://passkeys.dev/device-support/)). Users
outside the scope take **Everyone else**. A blank **Starting on** means immediately; until
that date, covered people are nudged instead of required. A per-user exemption beats
every scope rule, including System Managers.

Frappe's website page cache can hide the nudge and the passkey-required prompt. On Frappe v15
and v16 it serves a cached website page before any app code runs, so a page first rendered for a
guest (a public Web Page, say) reaches a signed-in user without them. Pages Frappe never caches
still show them: `/me`, `/passkeys`, portal list pages, web forms and Desk. The app keeps
signed-in renders out of that cache, because the prompt's data is per user. Enforcement is
unaffected: the prompt is a post-login interstitial, not the boundary.

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Always require a passkey from System Managers** (`passkey_enforce_privileged_always`) | On | System Managers (and Administrator), whatever is chosen below. Hidden when scope is *All users*, because they are already included. Turning it off under *Selected roles* warns. A per-user exemption still wins. |
| **Also require a passkey from** (`passkey_enforce_scope`) | No one | *No one*, *Selected roles*, or *All users*: who is covered besides System Managers. People covered are asked to add a passkey right after they sign in, and can put it off until their skips run out. Their password still signs them in. |
| **Roles** (`passkey_enforce_roles`) | *empty* | Shown when scope is *Selected roles*. A user is covered if they hold **any** of these roles. |
| **Starting on** (`passkey_enforce_after`) | *blank* | Blank means immediately. Until this date, covered people are nudged instead of required. A past date is immediate. Shown when scope is not *No one*, or System Managers are always included. |
| **Everyone else** (`passkey_everyone_else`) | Nudge | People not covered above: *Nudge* (a dismissible prompt, capped below) or *Off* (nothing). Hidden when scope is *All users*. The exempt marker takes this rung too. |
| **Skips allowed** (`passkey_enforce_grace_logins`) | 3 | How many sign-ins someone covered can put off the request (“Remind me later”, or closing it) before it can't be put off. A sign-in spends at most one skip, even if the endpoint is retried or multiple tabs render the prompt. `0` means it can't be put off from the first sign-in. Under *Degrade to Nudge*, “I can't set one up here” still lets them past it, recorded in the Activity Log as `passkeys:enforce_incapable_device`, once a day per browser tab (and again if **Device cannot create a passkey** changes). Shown under **When a passkey is required**. |
| **Device cannot create a passkey** (`passkey_enforce_incapable`) | Degrade to Nudge | What to do when a device cannot create a passkey (no platform authenticator and no cross-device option), or the user says so once their skips are used: the button reads “I can't set one up here” under *Degrade to Nudge* and “Contact administrator” under *Block + Notify Admin*. *Degrade to Nudge* uses the ordinary opt-out, prompt cap and cooldown on both Desk and portal, and never locks the device out; *Block + Notify Admin* keeps prompting and emails the System Managers, at most once a day per person. The Activity Log (`passkeys:enforce_incapable_device`) records the user's answer and, under *Block + Notify Admin*, a device that can't, once a day per browser tab (and again if this setting changes). Under *Degrade to Nudge* a device that can't is let in without a record. |
| **Maximum prompts per user** (`passkey_nudge_max_prompts`) | 3 | How many times the dismissible prompt may appear. Applies to *Everyone else* = Nudge, to covered people before **Starting on**, and to incapable devices under *Degrade to Nudge*. Counters are server-side per user (a three-browser user gets 3 prompts total, not 9). |
| **Days between prompts** (`passkey_nudge_cooldown_days`) | 30 | Minimum days between those prompts. |
| **Conditional Create** (`passkey_conditional_create`) | On | Lets the browser silently save a passkey after a password sign-in to Desk, where it supports this (no dialog). It runs only for someone who would get the reminder at that sign-in: not yet required, no passkey for this site, not opted out, and within the prompt cap and cooldown. Website pages never do it. The server only allows this off a **password**-seeded fresh-login window. The owner still gets the "passkey added" email; it says their browser saved the passkey after a password sign-in. Off: the server refuses it, and only the explicit nudge/enroll flow creates passkeys. |

While **Also require a passkey from** isn't *No one*, or System Managers are always included, and a
login mode is on, the form shows how many covered people have no passkey yet, and when that was
counted: it counts when the form opens, after each save, and when you select **Count again**; when
only System Managers are covered, a line under it says **Always require a passkey from System
Managers** is why. Changing **Also require a passkey from**, **Roles**, **Always require a passkey
from System Managers**, a login mode, or the RP ID or origins counts that unsaved choice a second
after you stop changing it: the form shows **Counting who will be affected…**, then how many people
the change covers who don't have a passkey yet. The save itself never runs or waits for a count. If
it fails or has no answer within about 30 seconds, the form says **We couldn't count who this change
affects. Click Count again to retry.** instead of a number. Each count is one database query, about
0.1 s on a 20,000-user test site (MariaDB 11.8).

For sites upgrading from before 15.0.0, the migration maps the old enrollment policy and scope
to these settings. Non-enforcing policies also turn off **Always require a passkey from System
Managers**. Users with the legacy **Passkey Enforcement Exempt** role keep their exemption as
a per-user flag; the role assignments are left in place.

Enforcement is a prompt after sign-in, not a sign-in block, though **Block + Notify Admin** can keep
someone out of the app. When it stops someone, see
[The enrollment prompt blocks a user](recovery.md#the-enrollment-prompt-blocks-a-user).

Enforcement, Passkey-only sign-in and disabled password login govern interactive sign-in only;
API-key and OAuth-token requests are not subject to them (see
[API keys and OAuth tokens](security.md#api-keys-and-oauth-tokens)).

## Security

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Hard-fail on Sign Count Regression** (`passkey_sign_count_hard_fail`) | Off | Controls what happens when an authenticator presents a signature counter *lower* than the stored value (a possible clone signal). Off (default): the sign-in proceeds, the credential is flagged, and its owner is emailed the first time it is flagged (when **Notify on Passkey Changes** is on). On: such an assertion is rejected. A counter that is *equal and non-zero* (a replay) is always rejected regardless of this knob. |
| **Maximum Passkeys per User** (`passkey_max_per_user`) | 10 | Per-user cap on stored passkeys, disabled and stale ones included; adding one is refused once a user has that many. Lowering it does not delete existing rows. |
| **Re-authentication Window (Seconds)** (`passkey_reauth_window`) | 600 | Lifetime of the "sudo" window — how long after a fresh password or passkey login (or a password / passkey re-auth) the management surface lets a user add or delete passkeys without confirming again. Longer is more convenient and less strict; shorter re-prompts sooner. Does not affect action-confirmation grants, which are always single-use and short-lived. |
| **Allow First Passkey After Email-Link or Social Sign-in** (`passkey_allow_first_enrollment_on_external_login`) | On | When **Login with Passkey** is also on, lets a user with no usable passkey who signed in by email link, social/OAuth, LDAP or any other login the app does not classify as a password or passkey login, enroll a **first** passkey within the Re-authentication Window. The app cannot re-verify those sign-ins itself, so they unlock only this one step, and each use records a risk event. It is refused on second-factor-only sites because the same external login would be vetoed after enrollment while no passkey first-factor route exists. Off: social-only accounts with no password cannot bootstrap a passkey. Subsequent adds always need a full sudo window. Shown only while **Login with Passkey** is on. |

### Passkey-only sign-in by role

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **System Managers sign in only with their passkey** (`passkey_only_system_managers`) | Off | Once a System Manager has a usable passkey, every other sign-in is refused: password, one-time code, email link, social login, LDAP, and a custom page that calls `login_as`. |
| **Roles that sign in only with their passkey** (`passkey_only_roles`) | *empty* | The same rule for anyone who holds one of these roles. |
| **Also tell this address** (`passkey_only_notify_address`) | *blank* | Gets an email when a covered person adds their first passkey, and when a [setup link](recovery.md#a-user-lost-their-passkey) is made or used. The person always gets one, whatever **Notify on Passkey Changes** says. Shown while one of the two fields above is set. |

- **No passkey yet: nothing changes.** The person signs in as before. What asks them to add a passkey
  is the [Enrollment](#enrollment) settings: include the same people there. A save warns when a
  role here is not asked there.
- Only an enabled passkey made for this site counts. The rule pauses while both login modes are off.
- It is checked on the server at every sign-in, so a role added later counts at the next one.
  Sessions that are already open stay open.
- **Administrator is exempt**, as the emergency way in. An exemption from the passkey requirement
  does not lift this rule.
- A refused sign-in writes an Activity Log row (`passkeys:sign_in_refused`).
- API keys are not sign-ins and keep working. An app that issues its own tokens must ask
  [`passkeys.api.native`](rest-api.md#python-api--native-passwordless-sign-in) itself.
- For one person instead of a role, use [their own switch](#per-user-passkey-only-sign-in).

## Notifications

| Field | Default | What it does / consequence of changing it |
|---|---|---|
| **Notify on Passkey Changes** (`passkey_notify_on_change`) | On | Sends the account owner an email whenever a passkey is added, removed, disabled, enabled again, or flagged, or Passkey-only sign-in is turned on or off. This email is the **compensating control for registration hijack** — a user who did not initiate the change can react. The added and flagged emails say to remove the passkey on the My Passkeys page (`/passkeys`), with a link when `host_name` is set in site config. Turning it off is warned against; only do so on mail-less development sites. Activity Log rows are written either way. |
| **Notify on OTP Fallback** (`passkey_notify_password_fallback`) | Off | Shown when **Passkey as Second Factor** and its OTP fallback are on. Emails a passkey holder when, after their password, they switch from the passkey to a one-time code; it is sent when the code step starts, whether or not the code is then entered. |
| **Log password sign-ins by passkey holders** (`passkey_notify_password_login`) | Off | When on, records an Activity Log risk event whenever a user who holds at least one usable passkey signs in with their password instead. This is telemetry, not an email — it surfaces accounts still leaning on the password so an operator can drive enrollment. Opt-in and off by default *specifically* so the "does this user have a passkey?" lookup never touches the hot login path on a default site; a site that wants the signal turns it on. |

## The two-factor floor (both directions)

"Passkey as Second Factor" is enforced structurally, by keeping core's Two Factor
Authentication turned on. The app guards this pairing from **both** sides:

- **Enabling passkey 2FA** requires System Settings → *Enable Two Factor
  Auth* to already be on. Saving Passkey Settings with
  `passkey_as_second_factor` on while core 2FA is off is refused. The reason:
  the app relies on core's 2FA machinery as a structural floor in addition to its
  own login veto.
  If core 2FA is on but *no role* has two-factor enabled, the save proceeds with
  an orange warning (the backstop then covers nobody — enable it for role `All`).

- **Disabling core Two Factor Authentication** is refused while
  `passkey_as_second_factor` is on. Attempting to turn *Enable Two Factor
  Auth* from on to off in System Settings throws, because it would
  silently evaporate the backstop while the passkey-2FA UI kept working. Turn off
  "Passkey as Second Factor" in Passkey Settings first.

A raw `bench console` / `db_set` edit can bypass both validators and leave the
two desynced (`passkey_as_second_factor=1` while core 2FA is off). The final login
veto still blocks enrolled users, and the security posture panel on the Passkey
Settings page flags the missing floor.

For a user with a usable passkey, the second-factor requirement is enforced at the final login
hook, not only by the app's login-page JavaScript. Password, email-link, social/OAuth, LDAP, and
other core login paths are vetoed unless this app completed the passkey step or explicitly handed
the user to core OTP via `fallback_to_otp`. That OTP handoff creates a short-lived, one-time marker
bound to core's `tmp_id`; a direct call to core OTP without that marker remains blocked. The rule
also applies to **Administrator after Administrator has explicitly enrolled a usable passkey**.

Every password-to-passkey ceremony captures a keyed, non-reversible version of the current password
hash at the password leg and compares it again immediately before session minting. A password
rotation during the ceremony therefore fails closed without retaining the password for the normal
passkey-only leg. The password itself is retained only where an allowed OTP fallback, or an external
authentication account without a local hash marker, requires core to re-authenticate.

A passwordless sign-in (**Login with Passkey**) already counts as two factors: the app accepts it
only when the user both holds the passkey and was verified on the device (PIN, fingerprint or face),
so Frappe's own two-factor prompt is not asked after it, even for a user whose role has two-factor
authentication on.

## Settings interaction matrix (operator terms)

| Situation | What happens |
|---|---|
| Both login modes off (freshly installed) | Legal "paused" state. Login and second-factor ceremonies refuse, all UI removes itself, credential rows are preserved, and the action-confirmation primitive still works. |
| Only "Passkey as Second Factor" on ("2FA-only" site) | Legal for users who can start the app's local password flow. The passwordless login button does not appear. An enrolled social-, LDAP-, or email-link-only account cannot complete those alternate paths because the final veto requires this app's passkey/OTP handoff; keep "Login with Passkey" on for such accounts. |
| Enable passkey 2FA while core 2FA is off | Refused at save. Turn on Two Factor Authentication first. |
| Turn core Two Factor Authentication off while passkey 2FA is on | Refused at save. Turn off "Passkey as Second Factor" first. |
| Turn both modes off after a config change made a stored origin invalid (for example `http://localhost` once `developer_mode` is off) | Allowed, and later saves with both modes off are too. Editing the RP settings or enabling a mode is refused until the origin is fixed, and sign-ins ignore that origin. |
| Turn off the last passkey-capable mode while a user with Passkey-only sign-in on exists | Refused at save, with the flagged users listed. Keep a passkey login mode on, or clear "Passkey-only sign-in" on those users first. This holds whether the last mode is "Login with Passkey" or "Passkey as Second Factor". |
| A user with Passkey-only sign-in on does the password→passkey second-factor flow | Allowed — that path is a passkey login, so it satisfies the account's passkey-only rule. |
| An enrolled second-factor user uses password, email link, social/OAuth, LDAP, or another core login path | The final login is vetoed unless this app completed passkey verification or issued and then consumed the one-time OTP fallback marker. This includes an enrolled Administrator. |
| A user with Passkey-only sign-in on, with Login With Email Link on | The email-link path is closed for that user; only their passkey gets them in. |
| OTP fallback off (or the user's roles don't have two-factor authentication on) and a passkey holder loses their authenticator | No self-service downgrade — admin recovery only (see [`recovery.md`](recovery.md)). |
| "Passkey as Second Factor" on together with "Disable Username/Password Login" (core) | A dead combination for enrolled users — the app's password leg has nothing to run against, and alternate login completions are final-vetoed. Refused at save, from either settings page, while "Passkey as Second Factor" is the only passkey mode. With "Login with Passkey" also on, the save proceeds, and the form shows a warning. |
| Change notifications off while a login mode is on | The save proceeds, and the form shows a warning: this weakens the main defence against registration hijack. |

Login-veto rows above apply to users with usable credentials. Stale-only users are not subject
to those per-user vetoes; the stored flags and settings-save guards remain in place.

## Per-user "Passkey-only sign-in"

The switch on `/passkeys` and the **Passkey-only sign-in** box on the WebAuthn User Handle
are the same setting (`passkey_only_login`).

This is a **per-user** switch (on the user's WebAuthn User Handle row), not a
site setting. It disables password / email-link / social first-factor login for
that one user while a usable passkey exists. An existing password hash is kept. With only stale
keys, the flag persists but its veto pauses; it applies again when a usable key exists. It is the
lever for "no passwords for this account". Site-wide, core's System Settings refuses
**Disable Username/Password Login** unless a Social Login Key, LDAP or **Login with email link** is
on; passkeys don't count.

- The user's own switch needs a fresh **passkey** confirmation — never a password and
  never a sudo window. (A password must not be able to switch off the very flag that says
  "a password is not enough".) Turning it on there requires **at least two usable
  passkeys**, so a single lost device never locks the account out.
- While it is on and the account has a usable passkey, the password doesn't confirm either:
  adding or removing a passkey, or an action that accepts a password, takes a passkey (as under
  **Disable Username/Password Login**). Administrator is exempt here too.
- Turning it on or off, by anyone, emails the user (while **Notify on Passkey Changes** is on) and
  writes an Activity Log row (`passkeys:passkey_only_set` / `passkeys:passkey_only_cleared`).
- A **System Manager** can clear it on the user's **WebAuthn User Handle** form; that is
  how a user who lost every passkey is recovered
  ([A user lost their passkey](recovery.md#a-user-lost-their-passkey)). Turning it on from
  that form requires at least one usable credential and a passkey login mode.
- **Administrator is exempt only from this per-user passkey-only sign-in veto.** That preserves the
  password break-glass path for an Administrator who has not opted into the passkey second factor.
  Once Administrator explicitly enrolls a usable credential while *Passkey as Second Factor* is
  active, alternate/core login paths are protected exactly like any other enrolled user's. The
  site-wide `disable_user_pass_login` flag also has no Administrator exemption. See
  [`security.md`](security.md) and [`recovery.md`](recovery.md).

## Transactional race protection

Security-sensitive read/modify/write paths take database locks in a consistent order. Credential
assertion bookkeeping re-locks the credential before advancing counters; UV setup locks the user and
credential; registration locks the user, handle, and credential census before applying the per-user
cap and insert; passkey-only credential deletion/toggling locks the shared login floor; Passkey
Settings mode changes lock the Single rows before checking flagged users; and the Passkey Settings /
System Settings floor checks read each other's values with locking reads. These locks protect the credential and mode floors. RP reads in ordinary census and ceremony
effect checks are uncached but non-locking; they can retain a request transaction snapshot. Only
bulk stale removal serializes its RP read with settings saves. See the
[RP-change residual risks](security.md#residual-risks), including the `host_name` overlap.

### Request hardening and numeric limits

Guest endpoints are counted by the app itself, per endpoint and per address, with Frappe's own
limit as a second layer: an IPv6 address counts with its /64, and a forwarded address with a port
counts as the address alone. The second-factor password step also counts each login name at one
address: 10 a minute per login name, under the address's 60 a minute. Each endpoint's limit is in
[Security](security.md#rate-limits-and-enumeration).
Credential audit records and the passkey-added email retain the full client IP.
Frappe's own lock after repeated wrong passwords counts failures per user and per IP address
(System Settings → **Allow Consecutive Login Attempts** and **Allow Login After Fail**). A
passwordless passkey sign-in neither checks nor feeds it. The second-factor passkey step and the
**One more step for this passkey** password step check the user's lock first, and a failed passkey
or wrong password there counts toward it. The app also stops that password step and the password
confirmation after 5 wrong passwords in 15 minutes.
Email login identifiers are trimmed and lowercased before authentication. Non-email usernames
(including `Administrator`) are trimmed but retain their case. Discoverable passkey login takes
no identifier; subsequent fallback legs use the canonical user stored by the server.

Login redirects remain core-sanitised by `frappe.utils.sanitise_redirect`; the app leaves core's login handler unchanged.

All five integer settings require values within these inclusive ranges when saved:

| Setting | Range | Reason for upper bound |
| --- | --- | --- |
| Maximum Passkeys per User | 1–100 | Allows many devices while bounding credential lists. |
| Maximum prompts per user | 0–100 | Keeps dismissible prompting finite and practical. |
| Skips allowed | 0–100 | Allows a staged rollout without an effectively unlimited number of skips. |
| Days between prompts | 0–365 | Allows up to annual reminders. |
| Re-authentication Window (Seconds) | 1–3600 | Limits reuse of fresh authentication to one hour. |

Zero prompts disables nudges, zero cooldown allows immediate repeat prompting, and zero skips
allowed blocks deferral immediately. Existing out-of-range settings must be corrected before their
next save. A stored 0 for **Maximum Passkeys per User** or **Re-authentication Window (Seconds)**,
which meant the default, is replaced with 10 and 600 when the site migrates.
