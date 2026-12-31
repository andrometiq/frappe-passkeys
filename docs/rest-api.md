# REST API reference

For integrators with **no JavaScript asset** — a native mobile app or a separate
single-page app. Every operation performed by the shipped UI and the
[headless JS API](custom-ui.md) goes through these whitelisted endpoints; this
page is the raw contract. A few System Manager endpoints that only the Passkey Settings form and
the User form's **Passkeys** section call are left out: they are not public API and can change in
any release ([RELEASES.md](../RELEASES.md#public-api)).

If you *can* load a script, prefer [`custom-ui.md`](custom-ui.md) — the headless API
handles the base64url encoding, the L3 JSON shapes, CSRF, and the retry contracts for
you. Read [`security.md`](security.md) and the [invariants](custom-ui.md#security-invariants-an-integrator-must-not-break)
before you build; a native app additionally needs [`mobile-apps.md`](mobile-apps.md).

---

## Conventions

- **URL**: `POST /api/method/<dotted.path>` (one endpoint is a `GET`, noted inline).
- **Body**: JSON. WebAuthn `credential` payloads follow the WebAuthn **Level 3
  JSON** shapes (`PublicKeyCredential.toJSON()` /
  `parseCreationOptionsFromJSON` / `parseRequestOptionsFromJSON`); `challenge`,
  `id`/`rawId`, `user.id`, `userHandle`, `signature`, etc. are **base64url**.
- **Success envelope**: Frappe wraps a whitelisted dict return as
  `{"message": <payload>}`. Login endpoints that mint a session instead return the
  core login envelope at the top level (`message: "Logged In"` for System Users or
  `message: "No App"` for Website Users, plus `home_page`).
- **Typed errors**: a refusal carries `exc_type` (the exception class name — match on
  **that**, never on message text) plus, for the 401 retry contracts, structured keys
  at the **top level** of the body. Codes: `CeremonyExpired` (401),
  `UnknownCredential` (401), `CredentialNotForThisSite` (401 — an existing credential belongs
  to another RP; never call `signalUnknownCredential` for it), `UVSetupRequired` (401), `PasskeyConfirmationRequired`
  (401), `CeremonyFailed` (401 — a signed-in user's registration, confirmation or password
  re-auth was refused; the session stays signed in, so the user can retry),
  `BrowserSessionRequired` (403 — the request was authenticated by an API key (`token` or `Basic`) or an OAuth bearer,
  not a browser session; an OAuth bearer passes only on the endpoints in
  [Native app — OAuth bearer token](#native-app--oauth-bearer-token) and only while that setting is on), `ImpersonatedSessionRefused` (403 — the session is impersonating the user
  through core's Impersonate, open to the Administrator and, on v16, to any role granted the User
  `impersonate` permission; every passkey write, confirmation and re-auth refuses it, while reads
  still answer — match this `exc_type`, not the message),
  `PasskeyServedByCore` (417 — the app has stood down for native core).
- **Auth / CSRF**: authenticated endpoints need a logged-in browser session **and**
  `X-Frappe-CSRF-Token: <frappe.csrf_token>` on the POST. The exception is a native app's OAuth
  bearer token on the endpoints listed under
  [Native app — OAuth bearer token](#native-app--oauth-bearer-token). Guest login endpoints are
  CSRF-exempt but bound to a `passkey_binder` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`,
  max-age 900 s) the server sets on `begin_login` and `login_with_password` and checks on every
  `verify_*`, on `complete_uv_setup` and on `fallback_to_otp` — run the whole ceremony in one
  first-party browser/client context so the cookie rides along.
- **Interactive authenticator required**: these are ceremony transport endpoints, not a
  server-to-server authentication API. A client must drive a platform, roaming, or cross-device
  WebAuthn authenticator and preserve the first-party cookie/session context.
- **Rate limits**: guest endpoints are counted by the app per client address (an IPv6 client by
  its /64; a forwarded `address:port` counts as the address), with core's per-IP `@rate_limit` as a
  second layer. `login_with_password` also counts each login name per address. Signed-in endpoints
  are counted per user. Each limit is listed per endpoint; exceeding one returns `429`.
- **Dormant shell**: endpoints return `417 PasskeyServedByCore` only when
  `frappe.passkey` advertises the exact handover marker
  `FRAPPE_PASSKEYS_APP_HANDOVER = "frappe-passkeys-app-handover-v1"`. Mere module presence blocks
  fresh installation but does not make an installed app dormant.

---

## Guest — first-factor (passwordless) login

The ceremony is discoverable-credential only: **no username is ever sent**, so there
is no account-enumeration oracle. `begin_login` → `navigator.credentials.get()` on
the client → `verify_login`.

### `passkeys.passkey.begin_login`

Mint assertion options + a single-use ceremony and set the binder cookie. The app's login page
gets the mode flags with the page and calls this only for first-factor options (and for the flags
when a page was rendered without them); other clients read the flags here. `state_id`/`options` require `login_with_passkey` and an operational RP.
Source: `passkeys/passkey.py:begin_login`. Rate limit: **30 / 60 s / IP**. Guest.

- **Args**: none.
- **Success** `200`:
  ```json
  {
    "message": {
      "enabled": true,
      "modes": { "first_factor": true, "second_factor": false },
      "state_id": "<opaque>",
      "options": { "challenge": "<b64url>", "rpId": "example.com",
                   "userVerification": "required", "allowCredentials": [], "timeout": 300000 }
    }
  }
  ```
  With first-factor mode off, `state_id`/`options` and the binder cookie are absent.
  With no operational RP (no RP or no valid web/app path), returns
  `{"message":{"enabled":false,"modes":{"first_factor":false,"second_factor":false}}}`
  without a binder cookie or Error Log. A valid app-only path remains operational.
  The binder cookie is set only when assertion options are issued.
- **Errors**: `417` served-by-core; `429` rate limit; `AuthenticationError` for a request
  host outside the configured origins when starting a first-factor ceremony.

### `passkeys.passkey.verify_login`

Verify the assertion, resolve the account from its `userHandle` + credential id,
enforce the user-verification policy, mint the session.
Source: `passkeys/passkey.py:verify_login`. Rate limit: **10 / 60 s / IP**. Guest.

- **Args**: `state_id` (string), `credential` (the `PublicKeyCredential.toJSON()`
  assertion — a JSON object, or a JSON string).
- **Success** `200`: the core login envelope at top level — `message: "Logged In"` for System Users
  or `message: "No App"` for Website Users, plus `home_page` (navigate there or reload);
  the session cookie is set.
- **Errors** (all `401`, match on `exc_type`):
  - `CeremonyExpired` — the `state_id` was consumed/expired or its RP is no longer current.
    Call `begin_login` again and run a **fresh** `get()` (never re-POST the same assertion).
  - `UnknownCredential` — the assertion references no live credential (for example, removed), or
    it carries no `userHandle`. Call `signalUnknownCredential` only when your assertion had a
    non-empty `userHandle`.
  - `CredentialNotForThisSite` — the existing credential was made for another RP. Show the
    refusal without calling `signalUnknownCredential`; it could work again after an RP revert.
  - `UVSetupRequired` — a UV=1 assertion against a credential that has not completed
    user-verification setup; the body carries a top-level `setup_id`. Continue with
    `complete_uv_setup`.
  - `AuthenticationError` — uniform failure (bad assertion, disabled account, wrong
    host, …). No detail is given by design.

### `passkeys.passkey.complete_uv_setup`

Finish a passkey whose `UVSetupRequired` was raised: a one-time password check
authorises the user-verification flip, then the session is minted. Stays available
even under `disable_user_pass_login` (the password is a factor for the flip, not a
password *login*). Source: `passkeys/passkey.py:complete_uv_setup`.
Rate limit: **5 / 300 s / IP**. Guest.

- **Args**: `setup_id` (from the `UVSetupRequired` body), `pwd` (string).
- **Success** `200`: the core login envelope (session minted).
- **Errors**: `CeremonyExpired` (401, including a missing/changed RP in setup state);
  `CredentialNotForThisSite` (401, the passkey was made for another RP; don't Signal it);
  `AuthenticationError` (401, incl. wrong password — throttled at 5 / 900 s / user).

---

## Guest — passkey as a second factor

Active only when `passkey_as_second_factor` is on. Password first (leg 1), passkey
step-up second (leg 2), speaking Frappe's own two-factor envelope so core paints the
result natively. These mirror a lot of core's `login()` / `authenticate_for_2factor`;
integrate them only if you are replacing the login page wholesale. Enrolled users get the
passkey step even when core's `should_run_2fa(user)` is false. Core's role/IP coverage
controls OTP for passkey-less users and whether OTP fallback can be offered to enrolled users.

### `passkeys.passkey.login_with_password`

Leg 1: verify the password via core `authenticate`, then return a passkey assertion
challenge inside core's `verification` / `tmp_id` envelope (or transparently fall back
to core OTP / plain login for users without usable passkeys, including stale-only users). Source:
`passkeys/passkey.py:login_with_password`. Rate limit: **60 / 60 s / IP**, and **10 / 60 s** per
login name at one IP. Guest.

- **Args**: `usr` (string), `pwd` (string).
- **Success** `200`: sets `verification` + `tmp_id` at the top level (core's 2FA
  idiom). When `verification.method == "Passkey"`, `verification.options` is the
  assertion request and `verification.fallback.otp` says whether a one-time-code
  fallback is offered; otherwise it is core's OTP/SMS/Email envelope, or a plain
  `"Logged In"` (System Users) or `"No App"` (Website Users), with `home_page`. An expired
  password (System Settings **Force User to Reset Password**) gets `message: "Password Reset"` and
  no session, but only on the plain arm; a passkey holder gets it from `verify_second_factor`, after
  the passkey. The reset link goes out as the site's own Frappe login sends it: emailed to the user
  from Frappe 16.36, in `redirect_to` before.
- **Errors**: `AuthenticationError` (401, incl. mode-off and bad password — uniform,
  "wrong password ⇒ no challenge"). Under **Disable Username/Password Login** it answers
  `AuthenticationError` ("Password sign-in is turned off for this site.").

### `passkeys.passkey.verify_second_factor`

Leg 2: verify the step-up assertion, re-authenticate, mint the session. Source:
`passkeys/passkey.py:verify_second_factor`. Rate limit: **60 / 60 s / IP**. Guest.

- **Args**: `state_id` (the leg-1 `tmp_id`), `credential` (assertion JSON).
- **Success** `200`: the core login envelope (session minted); for an expired password,
  `message: "Password Reset"` instead, and no session. The reset link goes out as the site's own
  Frappe login sends it: emailed to the user from Frappe 16.36, in `redirect_to` before.
- **Errors**: on a recoverable failure the `401 CeremonyExpired` body **re-arms** —
  it carries a fresh `state_id` + `verification.options` (three attempts total: the initial
  attempt plus at most two re-arms); their
  absence means terminal (restart at the app's password form; use OTP only through the offered
  `fallback_to_otp` flow).

The password leg records a keyed, non-reversible password-hash version and leg 2 compares it again
before minting the session. An RP change returns `CeremonyExpired` without `state_id` or
`verification` (no re-arm).
Password rotation or user disable during the ceremony is terminal and
fails closed. For enrolled users, the final login hook also vetoes alternate/core login paths unless
this app completed the passkey leg or issued the one-time OTP fallback marker.

### `passkeys.passkey.fallback_to_otp`

Abandon the passkey step-up mid-flow and hand off to core's one-time-code path
(re-checks the knob server-side). Source: `passkeys/passkey.py:fallback_to_otp`.
Rate limit: **5 / 300 s / IP**. Guest.

- **Args**: `state_id`.
- **Success** `200`: core's OTP envelope (`verification.method` OTP/SMS/Email).
  The handoff stores a short-lived marker bound to core's `tmp_id`; the final login hook consumes it
  once after core accepts the OTP. A direct core OTP flow has no marker and is vetoed for an enrolled
  second-factor user.
- **Complete the handoff**: POST `{"otp": "<code>", "tmp_id": "<core tmp_id>"}` to
  `/api/method/login` in the same cookie context. Use the new `tmp_id` from the OTP
  envelope, not the passkey `state_id`. Core accepts this POST without `usr`; success
  returns `message: "Logged In"` for System Users or `message: "No App"` for Website Users,
  along with `home_page` and the session cookie. Navigate to the returned `home_page`.

---

## Authenticated — registration (add a passkey)

Sudo-gated: the request's browser session must hold a live management window. A password or
passkey sign-in opens one for the Re-authentication Window (`passkey_reauth_window`), and so does a
confirmation of the `passkeys.manage` action (`verify_confirmation`, or `reauth_password`). The
window is not single-use: until it expires it covers every add and remove in that session. An
email-link or social sign-in opens a restricted window that allows only a first passkey, and only
when **Allow First Passkey After Email-Link or Social Sign-in** is on. `conditional_create` needs a
window opened by a password sign-in. Source: `passkeys/api/registration.py`.

### `passkeys.api.registration.begin_registration`

Issue creation options + cache the challenge.
Rate limit: **20 / 3600 s / user**.

- **Args**: `flow` (`"explicit"` default, or `"conditional_create"`).
- **Success** `200`: `{"message": {"state_id": "<opaque>", "options": <CreationOptionsJSON>}}`.
  Inject the `credProps` extension into `options` before `create()` so the
  discoverable state is reported.
- **Errors**: `401 PasskeyConfirmationRequired` when no sudo window is live — the
  body carries `action` (`"passkeys.manage"`), `payload_fingerprint` (null), and `methods`
  (`["passkey","password"]`). Run the `passkeys.manage`
  [confirmation](#authenticated--action-confirmation-passkey-signing), then retry
  `begin_registration`; the retry passes on the window the confirmation opened, and no grant header
  is checked. `conditional_create` is allowed only inside the window a **password sign-in** opened,
  and only while **Conditional Create** is on. A confirmation or password re-auth never satisfies it,
  so don't retry: fall back to the explicit flow. Also `ValidationError`
  (`passkey_max_per_user` reached; passkeys not configured; an unknown `flow`), and
  `CeremonyFailed` (401) for `conditional_create` while **Conditional Create** is off, when both
  login modes are off ("Passkeys are not enabled."), or for a page origin that isn't configured.

### `passkeys.api.registration.verify_registration`

Verify the creation response and persist the `WebAuthn Credential`. The global
`credential_id_sha256` unique index is the final arbiter of duplicate/hijack.
Rate limit: **20 / 3600 s / user**.

- **Args**: `state_id`, `credential` (the `create()` result JSON), `label`
  (optional; the DocType strips tags, drops every `<` and `>`, and caps it at 140 characters).
- **Success** `200`:
  ```json
  { "message": {
      "name": "<credential docname>",
      "label": "Laptop",
      "signal": { "rp_id": "example.com", "user_handle": "<b64url>", "credential_ids": ["<b64url>", "..."],
                  "name": "user@example.com", "display_name": "User Name" }
  } }
  ```
  The `signal` block feeds the optional WebAuthn Signal API
  (`signalAllAcceptedCredentials` / `signalCurrentUserDetails`); IDs include only usable keys
  for that response RP. Use it rather than a cached boot RP.
- **Errors**: `401 CeremonyExpired`; `CeremonyFailed` (401 — already registered /
  could-not-verify, an attestation that can't be parsed included / a `conditional_create` ceremony after **Conditional Create** was turned
  off / both login modes turned off / a page origin that isn't configured; the user stays signed
  in); `ValidationError` when the user reached `passkey_max_per_user` meanwhile (the cap is checked
  again here).

---

## Setup link — add a passkey after a lost phone

The page `/passkey-setup#<token>` drives these. The token travels in the URL fragment and the POST
body only. Source: `passkeys/api/setup_link.py`.

### `passkeys.api.setup_link.create_setup_link`

System Manager. Needs a fresh **passkey** confirmation of `passkeys.create_setup_link` bound to
`user` (call it through `frappe.passkeys.call`); a password or a sudo window is not enough. **20 /
3600 s / user**.

- **Args**: `user` (an enabled user; not Administrator or Guest, `ValidationError` otherwise).
- **Success**: `{url, minutes}`. The link works once, for 30 minutes.

### `passkeys.api.setup_link.begin_setup`

Guest. **20 / 60 s / IP**. Sets the binder cookie. It does not use the link up.

- **Args**: `token`.
- **Success**: `{state_id, options}`: creation options for the link's user, with user verification
  required.
- **Errors**: `CeremonyExpired` (unknown, used or expired link, a disabled user, or a user who got a
  passkey after the link was made), `CeremonyFailed` (someone else is signed in in this browser).

### `passkeys.api.setup_link.verify_setup`

Guest. **10 / 60 s / IP**. Saves the passkey and spends the link; no session is created.

- **Args**: `token`, `state_id`, `credential` (the creation response JSON).
- **Success**: `{user}`.
- **Errors**: as `begin_setup`, plus `CeremonyFailed` for a response that does not verify, has no
  user verification or comes from another browser. A refused response leaves the link valid.

---

## Authenticated — manage credentials

Source: `passkeys/api/credentials.py`. All resolve identity from the session user —
a `name` you don't own returns a **uniform** `DoesNotExistError` (no cross-user
oracle).

### `passkeys.api.credentials.list_credentials`

The caller's own passkeys. A read — **not** sudo-gated.
Rate limit: **60 / 60 s / user**.

- **Args**: none.
- **Success** `200`:
  ```json
  { "message": {
      "credentials": [
        { "name": "…", "label": "…", "enabled": 1, "flagged": 0, "flagged_reason": null,
          "rp_id": "example.com", "stale": false, "usable": true,
          "backup_state": 1, "backup_eligible": 1, "discoverable": "Yes",
          "aaguid": "…", "provider": "Example provider", "last_used_at": "…", "creation": "…" }
      ],
      "passkey_only_login": 0, "passkey_only_applies": true, "site_rp_id": "example.com"
  } }
  ```

`site_rp_id` is a string or null (no operational path). `stale` means a different/blank stored
RP or no operational site RP; `usable` means enabled and not stale. Disabled current-RP rows
are not stale. All rows, including stale and disabled ones, remain in the inventory and cap.
The stored `passkey_only_login` flag is not a statement that its login veto currently applies.
`passkey_only_applies` is false for Administrator, whom the veto never covers.

### `passkeys.api.credentials.rename_credential`

Display-only; no sudo. Rate limit: **20 / 3600 s / user**. Saved like a Desk edit: recorded in the
passkey's version history.

- **Args**: `name`, `label` (non-empty; cleaned as at registration).
- **Success** `200`: `{"message": {"name": "…", "label": "…"}}`, with the label as stored.
- **Errors**: `ValidationError` (empty label, or nothing left once cleaned).

### `passkeys.api.credentials.delete_credential`

**Sudo-gated** + last-credential guard. Rate limit: **10 / 3600 s / user**.

- **Args**: `name`.
- **Success** `200`: `{"message": {"deleted": "<name>"}}`.
- **Errors**: `401 PasskeyConfirmationRequired` (`payload_fingerprint: null`): run the
  `passkeys.manage` confirmation, then retry; the retry passes on the window it opened, and no grant
  header is checked. `ValidationError` when it would remove the last usable passkey of a
  passkey-only account or a site with password login disabled (message surfaced verbatim in
  `_server_messages`).

Stale removal is allowed by the last-passkey guard; ownership and sudo still apply. A removal ends
the caller's other sessions; the one making the request stays.

### `passkeys.api.credentials.set_passkey_only_login`

Turn password login off/on for the account. Gated on a **passkey grant only** — never
a password/sudo window ("a password must never disable the password-is-not-sufficient
flag"). Enabling additionally needs ≥2 usable passkeys and at least one passkey login mode on.
Rate limit: **20 / 3600 s / user**.

- **Args**: `enabled` (boolean: JSON `true`/`false`, or the form values `1`/`0`, `true`/`false`,
  `yes`/`no`, `on`/`off`).
- **Success** `200`: `{"message": {"passkey_only_login": 1}}`.
- **Errors**: `401 PasskeyConfirmationRequired` with `methods: ["passkey"]` and a
  `payload_fingerprint` over `{"enabled": <bool>}` — echo it **verbatim** into
  `begin_confirmation` (below); `ValidationError` (`enabled` is any other value, <2 usable
  passkeys, or both login modes off).

---

## Native app — OAuth bearer token

Off by default. When **Allow Native App (Token) Passkeys**
(`passkey_allow_native_app_tokens`) is on, a request authenticated by an active, unexpired OAuth
bearer token (`Authorization: Bearer <access token>`) may call these endpoints for the token's
own user. API keys (`token` / `Basic`) stay refused. The setting is read on every call, so turning
it off refuses the next call.

| Endpoint | Token rule |
|---|---|
| `passkeys.api.registration.begin_registration` / `verify_registration` | `flow` `"explicit"` only. A user with no enabled passkey may add a **first** passkey when **Login with Passkey** and **Allow First Passkey After Email-Link or Social Sign-in** are on (an Activity Log risk event records it). Any other add needs a token sudo window. |
| `passkeys.api.credentials.list_credentials` | Same reply as the browser call. |
| `passkeys.api.credentials.rename_credential` | Same reply as the browser call. |
| `passkeys.api.credentials.delete_credential` | Needs a token sudo window. |
| `passkeys.confirm.begin_confirmation` | `action` must be `"passkeys.manage"`; any other action is `BrowserSessionRequired`. `methods` is always `["passkey"]`. |
| `passkeys.confirm.verify_confirmation` | Returns `{"message": {"seeded": true}}` and no grant. It opens a token sudo window for **Re-authentication Window** seconds. |

- **Binding**: each ceremony and each token sudo window is bound to the user and to the SHA-256
  of the bearer token. Another token of the same user, or a browser session, cannot finish the
  ceremony or use the window (`CeremonyFailed` or `PasskeyConfirmationRequired`).
- **Sudo**: a `401 PasskeyConfirmationRequired` carries `methods: ["passkey"]`. Run
  `begin_confirmation` + `verify_confirmation` over the same token, then retry. A token caller
  can not use a password (`reauth_password` is refused), so a passkey whose user verification is
  not yet set up can not confirm over a token.
- **Not available over a token**: `set_passkey_only_login`, `reauth_password`, `get_signal_data`,
  `record_nudge`, `record_enforcement`, and every `@passkey_protected` action.
- Rate limits, user verification, origin checks (Android `android:apk-key-hash:<hash>` origins
  from **Trusted App Origins**), single-use challenges and their expiry are the same as in the
  browser.

---

## Python API — native passwordless sign-in

For an installed app that signs a native app in and issues its **own** tokens (OAuth, JWT). The
functions are Python only: they are not whitelisted and mint no session. Needs **Login with
Passkey** and **Allow Native App (Token) Passkeys** on; otherwise both raise
`AuthenticationError`. Source: `passkeys/api/native.py`.

| Function | Returns | Rate limit |
|---|---|---|
| `begin_authentication(client_binding: str \| None = None) -> dict` | `{"state_id": "<opaque>", "options": <RequestOptionsJSON>}`, a discoverable request (empty `allowCredentials`) | 30 / 60 s / IP |
| `verify_authentication(state_id: str, credential: dict \| str, client_binding: str \| None = None) -> str` | the verified user's name | 10 / 60 s / IP |
| `require_passkey_sign_in(user: str, exception=frappe.AuthenticationError) -> None` | nothing, or raises `exception` | none |

- `client_binding` is optional. When `begin_authentication` gets one, `verify_authentication`
  must get the same value. Use a per-attempt random value that only the app knows.
- `verify_authentication` applies the same checks as `verify_login`: single-use challenge with a
  300 s expiry, origin (web or Trusted App Origins), required `userHandle`, UV=1 on a credential
  whose user verification is set up, user enabled,
  sign-count replay refused, regression flagged (refused under **Hard-fail on Sign Count
  Regression**).
- `require_passkey_sign_in` works without the native setting. Call it wherever your app issues a token
  or an API key after a password or a one-time code, before you issue it. It refuses a user who signs
  in only with a passkey (their own switch, [by role](configuration.md#passkey-only-sign-in-by-role), or
  **Passkey as Second Factor**) unless `verify_authentication` proved it in the same request, and
  records the refusal. Issuing a token runs no login hook, so nothing else checks this.
- Errors: `CeremonyExpired` (unknown, used or expired `state_id`), `UnknownCredential`,
  `UVSetupRequired` (the user must finish one browser sign-in with that passkey first),
  `RateLimitExceededError` (429), and a uniform `AuthenticationError` for every other failure.
- Expose it through your own guest endpoint, with your own `@rate_limit`:

```python
import frappe
from frappe.rate_limiter import rate_limit

from passkeys.api import native


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=10, seconds=60)
def begin_passkey_login():
	return native.begin_authentication()


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=10, seconds=60)
def finish_passkey_login(state_id: str, credential: object):
	user = native.verify_authentication(state_id, credential)
	return issue_app_tokens(user)  # your app's token issuer


def issue_app_tokens(user):
	native.require_passkey_sign_in(user)  # one-time-code logins end here too
	...
```

Your endpoint owns what it does with the user: apply your own account checks too. If your endpoint signs the same user in with `login_as` in that request, the
session counts as a passkey sign-in.

---

## Authenticated — action confirmation ("passkey signing")

The re-auth engine. It mints the single-use grants that `set_passkey_only_login` and any app's
`@passkey_protected` method consume. A `passkeys.manage` confirmation also opens the management
window that registration and removal check. Source:
`passkeys/confirm.py`. Rate limits: **30 / 300 s / user** (`reauth_password`: 5 / 300).

### `passkeys.confirm.begin_confirmation`

Mint UV-required assertion options bound to an action (+ optional payload).

- **Args**: `action` (stable, globally unique action ID, at most 140 characters), and **either**
  `params`, the exact values the grant binds: one key per `bind_params` name, valued as the
  protected method receives it, written as JSON (a number for a numeric parameter; a date, datetime
  or time as text in Frappe's form, `"2026-12-01"`, `"2026-12-01 10:30:00"`), defaults included, no
  other keys, **or** `payload_hash`, the `payload_fingerprint` from the protected call's 401 (64
  lowercase hex digits), echoed verbatim (prefer it; never compute it client-side). The two are
  mutually exclusive.
- **Success** `200`: `{"message": {"state_id": "…", "options": <RequestOptionsJSON>,
  "payload_fingerprint": "…", "methods": ["passkey"],
  "action_label": "Release payment", "parameter_summary": [{"label":"Payment","value":"PAY-1"}]}}`.
  With a credential, the default `methods` list is `["passkey"]`. `password` is added only when the
  action sets `allow_password_fallback=True`; `sudo` only when it sets `allow_sudo_window=True`.
  The display fields are optional decorator metadata. `display_params` must be a subset of
  `bind_params`; undeclared values are never exposed and display metadata does not alter grant
	  binding.
	  A protected call publishes this policy to site-scoped Redis before returning its 401, so a
	  subsequent begin/reauth request may land on another worker. Unknown action IDs fail closed and
	  do not offer password fallback.
- **Errors**: `CeremonyFailed` (401) when the site has no working RP ID or the page origin isn't
  configured; `ValidationError` for an empty `action`, one longer than 140 characters or not a
  single line of printable text, a `payload_hash` that is not 64 lowercase hex digits, or both
  `params` and `payload_hash`; `429` past 30 / 300 s.

### `passkeys.confirm.verify_confirmation`

Verify the UV assertion, mint the grant.

- **Args**: `state_id`, `credential` (assertion JSON).
- **Success** `200`: `{"message": {"grant": "<opaque token>"}}`. Attach it as
  `X-Passkey-Grant: <token>` on the retried protected call.
- **Errors**: `CeremonyExpired` for consumed/expired state or an RP change before grant minting.
  `CeremonyFailed` covers an assertion outside the ceremony allowlist or one that fails
  verification, state that belongs to another user or session, an assertion without user
  verification, and a passkey whose UV setup is unfinished while this session's window wasn't
  opened by a password sign-in or `reauth_password`. If `CredentialNotForThisSite` is returned, the confirmation UI treats it as a
  failed confirmation, with no unknown-credential Signal.

### `passkeys.confirm.reauth_password`

Password fallback: seed a sudo window (bare `pwd`) or mint an action grant
(`pwd` + `action` + `payload_fingerprint`, only if the action allows password
fallback). Rate limit: **5 / 300 s / user**.

- **Args**: `pwd`, `action` (optional, at most 140 characters), `payload_fingerprint` (optional; the
  64 lowercase hex digits a 401 or `begin_confirmation` returned).
- **Success** `200`: `{"message": {"grant": "…"}}` with `action`; without it the window is seeded
  and the answer is `{"message": {"seeded": true}}`.
- **Errors**: `CeremonyFailed` (401) for a wrong password, the 15-minute lockout after 5 wrong
  passwords, password re-auth turned off for this account, or an action that needs a passkey;
  the reason is in `_server_messages`. `ValidationError` for an `action` longer than 140 characters
  or not a single line of printable text, or an `action` without a `payload_fingerprint` of 64
  lowercase hex digits. `429` past 5 / 300 s.

Confirmation offers passkeys only when the user has usable credentials. Password re-auth is
refused under site-wide password disable only while a usable credential exists; a signed-in
stale-only user can re-authenticate with a password where the action permits it. This does not
permit password sign-in or change a passkey-only switch without a passkey grant.

---

## Any visitor — what a page must show

### `passkeys.passkey.get_page_state`

`GET`, guest or signed in. **300 / 60 s / IP**. Behind `passkey_embed.js`
([custom UI](custom-ui.md#one-line-for-your-own-page)); reads only, never cached.

- **Args**: none.
- **Success**: `{js, css, boot}`: the asset URLs to load, in order, and for a signed-in user who is
  asked for a passkey `boot = {passkeys, csrf_token}`, the same verdict Desk gets. All empty when
  there is nothing to show, and for an API key or OAuth token.

---

## Authenticated — supporting endpoints

- **`passkeys.passkey.get_signal_data`** — returns `{rp_id, user_handle,
  credential_ids, name, display_name}` for the caller, with IDs filtered to that one RP. Returns null when no
  operational RP exists. A response with a null `user_handle` also cannot feed Signals.
  Never substitute `location.hostname`;
  use the response's `rp_id`. A valid payload with `credential_ids: []` is
  different from null and may signal the empty list.
  Rate limit: 60 / 60 s / user. Source: `passkeys/passkey.py:get_signal_data`.
- **`passkeys.passkey.record_nudge`** (`event`) — folds an enrollment-nudge event
  (`"shown"` / `"declined"` / `"opt_out"`) into per-user cadence state and returns
  `{"nudge_state": …}`. `shown` counts toward the
  prompt cap (send it only after the prompt renders) and `opt_out` stops future prompts, so the
  cadence depends on both. Rate limit: 30 / 3600 s / user.
- **`passkeys.passkey.record_enforcement`** (`event`) — records `"defer"` or `"incapable"` and
  returns `{"enforcement_state": …}`. For both endpoints an unknown event is `ValidationError`, and
  an impersonated session is refused (`ImpersonatedSessionRefused`). A defer spends at most one skip
  per user/session, atomically across tabs and workers, and across a cache restart, while the
  server's current verdict allows skips. Events from users who are exempt, not covered, or already
  have a passkey leave enforcement state unchanged. Incapability alerts require the applicable
  Block + Notify Admin policy. Rate limit: 30 / 3600 s / user.
- **`passkeys.passkey.get_app_translations`** (`GET`) — the app's i18n catalog: its shipped
  translations plus the site's Translation rows for the app's own strings (those in
  `passkeys/locale/main.pot`), for rendering the shipped copy on v15/v16 pages. Responses are
  never cached (`private, no-store` where Frappe exposes response headers; Frappe v15 does not,
  and the client fetches with `no-store`), because the request's language can change without
  changing the URL. Rate limit: 30 / 60 s / IP.

---

## System Manager — RP settings and stale removal

All endpoints below use POST under
`passkeys.passkeys.doctype.passkey_settings.passkey_settings` (append the method name).
They require the **System Manager** role, accept normal administrator API authentication, and
return data under `message`. Limits are per calling user; exhaustion returns `429`.

### `get_rp_id_change_impact`

Read-only preview. **30 / 60 s / user**; no sudo required.

- **Args**: `rp_id` (string; blank derives from `host_name`), `passkey_origins` and
  `passkey_app_origins` (optional newline-separated strings). Omitted/null origins keep saved
  values; an empty string clears the corresponding explicit list for the preview.
- **Success**: `{current_rp_id, new_rp_id, new_off, stop: {passkeys, users}, start: {passkeys, users}}`.
  RP values may be null; `new_off` means no operational candidate RP. Counts include enabled
  rows only, with distinct users in each group. Nothing is saved.
- **Errors**: `ValidationError` for an invalid RP shape or explicit web/app origin line, including
  out-of-scope web origins and HTTP outside the developer localhost exception. A valid candidate
  with no operational path returns `new_off: true` instead. This is not a full settings-save
  validation: a save with a login mode on also validates the derived `host_name` origin and requires a
  web origin.

### `remove_stale_passkeys`

Delete stale, unflagged rows site-wide, including disabled rows. **3 / 60 s / user**;
no sudo required. Impersonated sessions receive `ImpersonatedSessionRefused` (403).

- **Args**: `site_rp_id` (exact operational RP from the settings context you displayed).
- **Success**: `{removed: <count>}`. Normal deletion hooks send owner notifications when enabled;
  flagged rows are kept, including rows flagged while removal waits. Already-removed rows are
  skipped. Deletion is irreversible.
- **Errors**: `ValidationError` if the operational RP is null or differs from the argument.
  Repair configuration or reload before retrying. The server locks settings, reads current RP
  values from that lock, then deletes through the controllers (settings → handle → credential).
  This serializes database RP saves, not `host_name` file changes.

### Existing settings reads

- `get_resolved_rp_id` (**30 / 60 s / user**) now returns
  `{rp_id, site_rp_id, configured_site_origin, origins}`. `rp_id` is the resolved configuration
  value; `site_rp_id` additionally requires an operational web/app path; `origins` are the web
  origins a sign-in trusts for the saved settings.
- `get_settings_context` (**30 / 60 s / user**) adds
  `stale_passkeys: {site_rp_id, passkeys, users, removable}`, or null when no operational RP exists.
  Counts include disabled stale rows; `removable` excludes flagged rows.

### Boot contract

Desk and portal boot add `site_rp_id`; `credential_count` now counts usable keys. Existing `rp_id`
remains the resolved configuration value. Only System Managers receive `rp_alert`: null when
both modes are off, otherwise `{reason, status, rp_id, site_host, suggested_rp_id, working_origins}`.
`status` is `off`, `app_only` or `web_works`; `reason` is `no_rp_id`, `invalid_rp_id` (a stored
Passkey RP ID that isn't a host name), `host_outside_rp`, `no_valid_origins` or null. A null reason
needs no banner. Origins and the site host come from configuration, never a caller's headers. `site_rp_id` describes operational scope separately from
the login mode switches.

---

## See also

- [`custom-ui.md`](custom-ui.md) — the headless JS API (does the encoding/CSRF/retries).
- [`mobile-apps.md`](mobile-apps.md) — native iOS/Android association (well-known files).
- [`install.md`](install.md) — the guest `GET /.well-known/passkey-endpoints` document for password
  managers ("Password-manager discovery").
- [`configuration.md`](configuration.md) — RP ID / origins the ceremony must run on.
- [`security.md`](security.md) — the enforced model, what is trusted, disclosure.
