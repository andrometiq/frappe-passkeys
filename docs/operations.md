# Operations — day-two playbooks

Running a site with passkeys enabled. For first install see
[`install.md`](install.md); for getting a locked-out user or admin back in see
[`recovery.md`](recovery.md).

## What is durable vs ephemeral

This matters for every backup, restore, and deploy.

**Durable — in the site database, travels with a backup:**

- `WebAuthn Credential` rows — the credential public keys, sign counters, backup
  flags, labels, and metadata. These are the authoritative record. No server
  secret is stored; a public key is useless to an attacker who steals a backup.
- `WebAuthn User Handle` rows — the opaque 64-byte user handles and the per-user
  *Passkey-only sign-in* flag. Deleting a handle requires removing all of that user's
  credentials first, including disabled ones: a credential without its handle can no
  longer sign in without a password.
- `Passkey Settings` — every knob.
- Per-user enrollment-nudge state, enforcement grace counters and incapable-device
  notification markers (default-value rows under the `__passkeys` parent). User renames
  carry these values forward; merges retain each existing target value and otherwise
  carry the source value. The old keys are removed. Merging two users who both have a
  WebAuthn User Handle is refused: delete the source user's passkeys and handle first.

**Ephemeral — in Redis, TTL-expiring, deliberately not durable:**

- In-flight login / registration / confirmation ceremonies and their challenges.
- The uv-setup step-up state.
- One-time OTP-fallback authorization markers (five-minute TTL).
- Action-confirmation grants and the "sudo" re-auth windows.
- The guest browser-binder cookie value hashes and the per-user
  password-failure throttle counters.
- A mark for each session ended by revoking a passkey, keyed by a hash of the session id and
  kept until well after that session would have expired. Every signed-in request costs two
  cache reads; Guest requests none. If the cache can't be reached, the read counts the session
  as not ended (logged once per worker) rather than failing the request.

A Redis flush (or a deploy that clears the cache) cancels only the ceremonies under
way: the worst case is a user retrying one sign-in. Nothing enrolled is
lost. Sudo windows and grants simply have to be re-earned. Two prefixes are registered in
`persistent_cache_keys`. The OTP-fallback one is there because core's stock OTP form omits
`usr`, causing a site-cache clear before the login veto consumes the marker; the marker keeps its
TTL and atomic, single-use consumption. The ended-session one keeps those marks across a
`bench clear-cache` or migrate. Both survive a site-cache clear, not a Redis flush.

## Before you enable passkeys on a production site

Release CI tests the app against pinned Frappe baselines; it does not test your deployment.
Before enabling passkeys on a site people depend on:

1. Take a database and private-files backup and confirm it restores. Keep a separate copy of the
   site's `encryption_key`: enabling a mode and verifying a credential export both need it.
2. Try the release on a staging copy behind the same TLS, reverse proxy, and host name as
   production, with the RP ID and Passkey Origins you will use.
3. Make sure an administrator can run the console recovery in [`recovery.md`](recovery.md)
   without relying on the login path you are changing.
4. Enable it for a small group first, with password login still on, and watch the
   [risk events](#monitoring-the-risk-events), enrollment failures, and support requests.
5. Turn on Enforce, passkey-only accounts, or OTP-fallback-off only after that period and a
   recovery drill have gone well.

To back out a rollout, turn both modes off in Passkey Settings — the reversible pause described in
[Disable vs uninstall](install.md#disable-vs-uninstall). That is a site decision, not a way to
unlock one user; lockouts go through [`recovery.md`](recovery.md).

## Changing the RP ID or moving domains

A passkey is **usable** only when enabled and its stored RP ID exactly matches the site's
operational RP ID (case-normalized). A different or blank stored RP ID is **stale**. Changing
from `login.example.com` to `example.com` also makes the old passkeys stale: widening the scope
does not migrate keys. Rows and private keys are kept; reverting to the original RP and working
origins makes retained, enabled passkeys work again. Disabled current-RP rows are not stale.

1. Before a move, keep a tested recovery path for a System Manager. Review **Passkey Settings →
   Relying Party**. The RP change confirmation previews enabled passkeys and distinct users that
   will stop or start working; invalid origin entries must be fixed before proceeding.
2. Set `host_name` for the destination and wait a minute (on version-16 each worker re-reads the
   site config within a minute), then set the RP ID and exact trusted origins and save. Blank RP
   uses the exact `host_name` host, so changing that host can change the RP without a settings
   dialog.
   Moving between trusted origins under an unchanged RP does not require re-enrollment.
3. Check the resolved configuration, the stale count and users' cards. Stale-only users can use
   their password (plus core OTP where required); their passkey-only flag persists and applies
   again as soon as one usable passkey exists. The OAuth password grant follows the same rule.
   Core **Disable Username/Password Login** remains enforced. Users without another method need
   [admin-assisted recovery](recovery.md#passkeys-fail-after-a-restore-or-host-change).
4. Have users enroll for the new RP. Stale rows still consume the per-user cap. Users can remove
   their own with a management re-authentication; a System Manager can filter **WebAuthn
   Credential → RP ID**, or use **Remove stale passkeys** in settings. The bulk action includes
   disabled stale rows, keeps flagged rows for review, and uses the usual removal notifications
   when enabled. Save RP ID or origin edits before using the action; its confirmation names the
   saved RP ID. Deletion cannot be undone. It refuses while no operational RP exists or when
   the RP changed since the page loaded; fix the configuration or reload first.

The System Manager's dismissible Desk banner distinguishes **off** (no operational RP/path,
passkey requirements paused), **app only** (mobile path survives, requirements still apply), and
**web works at other configured origins** (lists those origins). Missing RP or valid origins also
shows an off warning. The banner follows the current Desk page (home, list or form), below the
navbar, until dismissed for that diagnostic in the browser session. The fix link can suggest the
configured site's host in settings; it never saves automatically. Users see stale notes, an
enrollment prompt when only stale keys remain, or a site-off notice with Add hidden. Enforcement
grace is not reset by a move; an administrator can reset it for a user who needs time to enroll.

For a planned family of subdomains, choose an apex RP such as `example.com` **before enrollment**,
only if you control and trust its entire subdomain scope. Keep the exact origin allowlist narrow;
an apex RP does not automatically trust every origin. This lets a later move from
`login.example.com` to `portal.example.com` retain the RP and keys.

`host_name` takes effect without a restart: version-15 re-reads it on every request, and on
version-16 each worker keeps the site config for up to a minute. In-flight requests can still use
the old configuration; database changes also have a request-length visibility window. For a
strict cutover, stop incoming traffic, drain requests, change configuration, wait a minute, then
resume.
See [residual risks](security.md#residual-risks).

For a staging clone, repair the intended RP/origins and recover one manager first; do not
routinely clear everyone's passkey-only flags. After any restore, review the inventory: a
credential revoked after the backup was taken returns with the backup and may work again.

## Credential and counter incident response

- **Sign-count regression (possible clone).** When an assertion presents a
  signature counter lower than the stored value, the sign-in still succeeds, the
  credential is flagged (`flagged=1`, reason `sign_count_regression`) and its
  owner is emailed on the first flag only. With *Hard-fail on Sign Count
  Regression* on, the sign-in is refused instead, and nothing is flagged or
  emailed. A counter that is equal and non-zero (an exact replay) is always
  rejected. To respond: have the owner review recent sign-ins and delete
  the credential if they don't recognize it.

- **Impossible backup state.** If an authenticator's backup-eligibility flag ever
  changes from what was recorded at registration, or presents backed-up without
  being backup-eligible, the ceremony is refused outright. This needs no operator
  action — it fails closed.

- **Revocation.** Users revoke their own passkeys from the management surface
  (the Desk User form or the `/passkeys` portal page). A delete requires a live
  sudo window (a fresh confirmation or password
  re-auth) and refuses to remove a user's last passkey when that would lock them
  out. System Managers can revoke any user's credential from the WebAuthn
  Credential DocType — **prefer disabling (set `enabled=0`) over deleting** so the
  row survives for forensics. With **Notify on Passkey Changes** on, the owner is
  emailed. The app refuses to remove or disable the last usable credential while
  **Passkey-only sign-in** or site-wide password disable is set. Follow
  [account recovery](recovery.md#a-user-lost-their-passkey) for the correct order; the
  site-wide case requires its own recovery path.

  **Disabling or deleting a passkey signs its owner out.** When it is someone else's, the app
  ends every session of the owner (all of them, not 100 at a time), and the change email tells
  them they may need to sign in again; your own session stays. When it is
  your own, every other session of yours ends and the one you are using in the browser stays, so a
  lost device's session ends too (a bulk action, an API token or the console has no such session,
  so all of yours end). A session ended this way stays ended: its browser has to sign in again.
  If the sign-out can't be completed (for example, the site cache can't be reached at that
  moment), the passkey is still revoked, but some of the owner's sessions may still be signed in:
  the app records a `passkeys:sign_out_incomplete` risk event, emails the System Managers, and a
  save in the Desk form shows a warning. Clear the site cache once it is reachable. If a session
  couldn't be ended (Error Log `passkeys: ending a session failed` or `passkeys: sign-out failed`),
  clearing the cache doesn't end it: untick **Enabled** on the owner's **User** record and save, as
  below.
  **Remove stale passkeys** signs nobody out: a stale passkey cannot sign in on this site.

  For an account you believe someone is using right now, follow
  [Someone may be using the account right now](recovery.md#someone-may-be-using-the-account-right-now).

  To sign a user out without touching a passkey, open their **User** record, untick **Enabled**
  and save: Frappe ends the sessions of a user who is disabled. Tick **Enabled** again and save
  when they may sign back in. On version-16 and later, disabling also unticks the user's **Send
  Notifications For Email Threads**, **Send Me A Copy of Outgoing Emails** and **Allowed In
  Mentions**; restore them to what they were. Administrator cannot be disabled; for it, or to keep
  the account enabled, run this in the [console](recovery.md#console-access) (it commits on its
  own):

  ```python
  frappe.sessions.clear_sessions(user="user@example.com", force=True)
  ```

  Each of these but the passkey sign-out ends up to the 100 most recently active sessions at a time
  (the passkey sign-out ends them all); for an account that might have more, run the console line
  again until `frappe.db.count("Sessions", {"user": "user@example.com"})` returns 0. Ending
  sessions does not revoke the user's API
  keys or OAuth tokens; see [API keys and OAuth tokens](security.md#api-keys-and-oauth-tokens).

## Monitoring the risk events

Security-relevant events are recorded as **Activity Log** rows and structured log
lines.

Activity Log rows (filter on the `content` field, which is `passkeys:<event>`):

| Event | Meaning |
|---|---|
| `passkeys:passkey_added` / `passkey_removed` / `passkey_disabled` | A credential was added, removed, or admin-disabled. |
| `passkeys:passkey_flagged` | A sign-count regression / anomaly was recorded on a sign-in. |
| `passkeys:fallback_used` | A passkey holder completed the second factor with a one-time code instead. |
| `passkeys:external_login_enrollment` | The restricted first-enrollment-on-external-login path was used. |
| `passkeys:password_login_by_passkey_holder` | A user who holds a usable passkey signed in with their password instead. Recorded only when `passkey_notify_password_login` is on (default off). |
| `passkeys:sign_out_incomplete` | A passkey was disabled or removed, but some of its owner's sessions may still be signed in (for example, the site cache couldn't be reached). The System Managers are emailed too. Clear the site cache; see [Someone may be using the account right now](recovery.md#someone-may-be-using-the-account-right-now). |
| `passkeys:enforcement_exemption_granted` / `passkeys:enforcement_exemption_removed` | A System Manager exempted a user from the passkey requirement, or removed the exemption; the row's owner is that manager. |
| `passkeys:enforcement_grace_reset` | A System Manager reset a user's skips. |
| `passkeys:passkey_only_cleared` | Passkey-only sign-in was turned off for a user, by the user or a System Manager (for example with **Allow password sign-in again** on their User record); the row's owner is whoever turned it off. |
| `passkeys:enforce_incapable_device` | A user covered by the passkey requirement reported their device cannot create a passkey (the block-and-notify-admin path); always recorded, even when the admin email is deduped. |
| `passkeys:grant_issued` / `passkeys:grant_consumed` | A confirmation grant was issued or accepted for an action. A mismatched presentation spends the token without a `grant_consumed` event. |

Changes to **Passkey Settings** (who, when, old and new value) are in the form's timeline and the
**Version** log (`ref_doctype` = Passkey Settings). A raw write from `bench console`
(`frappe.db.set_single_value`, `db_set`), as in the recovery one-liners, leaves no Version row.

Structured errors are in **Error Log**; filter its `method` (title) field for `passkeys:`. Rows
logged by a refused request, Desk boot or a page render appear after up to 15 minutes, once the
scheduler runs. A failed publication of a `@passkey_protected` action's policy to the cache is the
exception: it goes to `logs/passkeys.log` (the `passkeys` logger, at ERROR), not to Error Log.
Grant audit lines are also written at INFO to the `passkeys` logger, outside the Activity Log
transaction. Frappe's default log level drops INFO, so treat the Activity Log as the record
unless you have raised that logger's level. Entries worth alerting on:

- `passkeys: request host … not in configured origins` — a request reached the
  site on a host outside the configured origins (proxy misconfig, domain move,
  or a clone). Diagnose with the host-change playbook above.
- Grant issued / consumed lines (logger `passkeys`) — the audit trail for the
  action-confirmation primitive.

For enrolled second-factor users, alternate/core login completions are expected to fail unless this
app completed the passkey or its `fallback_to_otp` flow issued the one-time marker consumed after
core OTP succeeds. A direct core OTP completion without that marker is not a supported bypass. A
password rotation between the password and passkey legs also fails by design because the ceremony's
keyed, non-reversible password-hash version no longer matches.

## Get alerts on passkey events

Every event in the [table above](#monitoring-the-risk-events) is an Activity Log row, so a Frappe
**Webhook** can send each one to a chat, paging or SIEM endpoint as it happens, with no code. This
works on Frappe 15 and 16. In Desk, create a **Webhook** with these settings:

| Field | Value |
|---|---|
| **DocType** | `Activity Log` |
| **Doc Event** | `after_insert` |
| **Condition** | `doc.content and doc.content.startswith("passkeys:")` |
| **Request URL** | Your receiver's HTTPS address. |
| **Request Method** | `POST` |
| **Request Structure** | `JSON` (the form adds a `Content-Type: application/json` header). |
| **JSON Request Body** | The template below. |
| **Enable Security**, **Webhook Secret** | On, with a long random secret, so the receiver can check each request. |

The rows this app writes have a `content` that starts with `passkeys:`; Frappe's own rows, such as
sign-ins and sign-outs, don't, so the condition skips them. To send some events only, list them, for example
`doc.content in ("passkeys:passkey_flagged", "passkeys:sign_out_incomplete")`. The
`grant_issued` / `grant_consumed` rows come with every confirmed action; add
`and not doc.content.startswith("passkeys:grant_")` to leave them out.

```jinja
{
  "event": {{ doc.content | tojson }},
  "user": {{ doc.user | tojson }},
  "subject": {{ doc.subject | tojson }},
  "time": {{ doc.communication_date | tojson }},
  "log": {{ doc.name | tojson }}
}
```

`event` is the `passkeys:<event>` value from the table, `user` the account it concerns, `subject` a
one-line description (for example `Passkey added: Work laptop`), `time` when it was recorded (site
time zone), and `log` the Activity Log row's name. `tojson` keeps a passkey label that contains
quotes valid JSON.

Frappe sends the request from a background job once the row is committed, so the site's worker must
be running; each attempt is recorded in **Webhook Request Log**. With **Enable Security** on, every
request carries an `X-Frappe-Webhook-Signature` header: the base64-encoded HMAC-SHA256 of the request
body, keyed with the Webhook Secret. Reject a request whose signature doesn't match.

## The self-hoster password-disable override (advanced, at your own risk)

**Goal:** a site that wants *passwords fully disabled site-wide* with passkeys as
the only first factor, on v15 / v16, before Frappe core natively supports it.

**Why it isn't already possible on released branches.** Two separate things:

1. Core refuses to *turn on* `disable_user_pass_login` unless at least one of
   Social Login, LDAP, or Login With Email Link is enabled
   (`validate_user_pass_login`). Passkeys are not yet in that allowlist on
   v15 / v16.
2. Even if it were on, `disable_user_pass_login` is enforced at login by throwing
   for **any** username/password login — including Administrator (core's login
   path has no Administrator exemption for this flag, unlike the per-user
   passkey-only veto).

Because of (1), the released-branch levers for "no passwords" are the **per-user
`passkey_only_login` flag** (documented in [`configuration.md`](configuration.md))
or simply leaving email-link on — not the site-wide switch.

**The override**, for operators who accept the risk, is a local patch to core's
`validate_user_pass_login` so it counts an enabled passkey login mode as a
surviving method, letting you turn `disable_user_pass_login` on. Passkey login
does not go through core's `login()`, so it keeps working with the flag on;
password first-factor login is then refused site-wide. Email-link and social login do not
go through that check, so they stay open for any user who is neither Passkey Only nor enrolled
with passkey as a second factor; turn them off separately (System Settings for email-link, the
Social Login Key records for social login) if passwords are meant to be the only thing removed.

**When it is safe:**

- Every user who must retain access — **including Administrator** — has at least
  one enrolled, working passkey, verified *before* you flip the switch.
- You keep tested operator access outside the login path, and have rehearsed
  [recovery of one manager](recovery.md#no-system-manager-can-sign-in).

**When it is a foot-gun:**

- Flipping `disable_user_pass_login` on while Administrator has no working passkey
  locks the site's owner out of the password door too — this flag, unlike the
  per-user passkey-only rule, does **not** exempt Administrator.
- It is a local core patch: it is reverted by any Frappe upgrade, and it is
  outside the app's mergeability guarantees. Re-apply and re-test after every
  update.

**Recovery:** use [the recovery guide](recovery.md#password-login-is-disabled-site-wide).
Recover one account first. Reopening password sign-in site-wide is a last resort,
at your own risk: for that window the whole site is not protected by the password-disable
control. Verify the requester's identity out of band and rule out a planned attack,
including social engineering an admin into lowering defences. The guide keeps the
console change and its restoration steps together.

The upstream plan replaces the local validator override by adding passkeys to
core's `validate_user_pass_login` allowlist, so a local patch would no longer be needed.

## Console authority (stated once)

Raw database writes from an operator console bypass DocType validation and document
hooks, including credential-count and settings guards. Document saves still run their
controllers. Use that authority to restore one trusted manager when nobody can reach
Desk; see [console access](recovery.md#console-access). Site-wide protection changes
are reserved for the guide's last resort.

**Administrator break-glass boundary:** Administrator is exempt from the per-user passkey-only
login veto only. If Administrator has a usable credential while Passkey as Second
Factor is active, alternate/core login paths require the app's passkey or one-time OTP fallback like
any other enrolled user. The site-wide `disable_user_pass_login` flag also has no Administrator
exemption. Keep tested console access outside the login path; do not treat an Administrator password
as an unconditional recovery guarantee.
