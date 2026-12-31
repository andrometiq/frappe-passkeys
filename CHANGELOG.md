# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each release branch carries its own
version: the first public release is 15.0.0 (`version-15`, for Frappe v15) and 16.0.0
(`version-16`, for Frappe v16), with the same features and fixes.

## [Unreleased]

### Added

- Passkey Settings: **Allow Native App (Token) Passkeys** (`passkey_allow_native_app_tokens`, off
  by default). On, a native app's OAuth bearer token may add, list, rename and remove its own user's
  passkeys; each ceremony and the confirmation window are bound to the token. API keys, the
  passkey-only switch, password re-auth and `@passkey_protected` actions stay browser-only
  (`docs/mobile-apps.md`).
- `passkeys.api.native`, a Python API for an installed app that issues its own tokens:
  `begin_authentication()` returns `{state_id, options}` and `verify_authentication(state_id,
  credential)` the verified user name, with no session. It needs **Login with Passkey** and the new
  setting, and keeps every first-factor check. `require_passkey_sign_in(user)` refuses a token login
  of a user who signs in only with a passkey: an app that issues tokens or API keys after a one-time
  code must call it, because no login hook runs there.
- Passkey Settings → Security: **Passkey-only sign-in by role** (`passkey_only_system_managers`,
  `passkey_only_roles`, `passkey_only_notify_address`; all off or empty by default). A covered person
  who has a usable passkey is refused on every other sign-in; one without a passkey signs in as before
  (`docs/configuration.md`).
- **Create a passkey setup link** on another user's record: a one-time link, valid for 30 minutes, for a
  user who lost their passkey. Only a System Manager who confirms with their own passkey can make
  one, and it only adds a passkey (`docs/recovery.md`).
- One line, `<script src="/assets/passkeys/js/passkey_embed.js" defer></script>`, brings the reminder
  to a page with its own HTML, and a `<passkey-login>` element puts the sign-in button there
  (`docs/custom-ui.md`).
- A sign-in refused because the user signs in only with a passkey writes an Activity Log row,
  `passkeys:sign_in_refused`.

### Changed

- `session.require_management_sudo` takes a `session.Caller` (from `session.require_caller()`)
  instead of a user name.

### Fixed

- Sign-in with a passkey asks the browser for user verification (`required`, was `preferred`), which
  the server always demanded. Chrome on Linux skipped the PIN for `preferred`, so every sign-in with a
  passkey from Google Password Manager was refused there.

## [15.0.11] / [16.0.11] — 2026-12-02

### Upgrade notes

- A confirmation grant is read only from the `X-Passkey-Grant` header. Server tests that set
  `frappe.local.form_dict["_passkey_grant"]` must send the header instead (see
  `test_confirm_api.py`). `passkeys.session.GRANT_KWARG`, that form key's name, was removed.
- **Maximum Passkeys per User** and **Re-authentication Window** no longer accept 0, which
  silently meant 10 passkeys and 600 seconds. The upgrade stores 10 and 600 where 0 was saved, so
  nothing changes at runtime.
- `frappe.passkeys.manage` no longer has `renderReadOnlyInventory` or `renderEnforcementAdmin`, and
  `frappe.passkeys_manage_common` no longer has `enforcementAdminViewModel` or the `enforceAdmin*`
  COPY strings. None was documented, but they shipped on these public globals in 15.0.10 / 16.0.10.
  Their only caller, the User form's script, now renders another user's Passkeys section itself: a
  custom script that called them can copy them from `passkeys/public/js/user_passkeys.js`, where
  `renderReadOnlyInventory` is now `renderInventory`. The form looks and works as before.
- A stored **Passkey RP ID** that is an IP address other than `127.0.0.1`, ends in a number, has a
  wildcard or other punctuation, or has `ß`, `ς` or a zero-width joiner is no longer used, and
  neither is a **Passkey Origins** line whose host is one of these; 15.0.10 and 16.0.10 accepted
  them. While a login mode is on, every Passkey Settings save is refused until the value is fixed;
  turning both modes off still saves. Until then a refused RP ID turns passkeys off on the site, as
  does a refused origin that was the site's only one. Off pauses the passkey requirement and stops
  the second-factor and passkey-only checks, so a user with **Passkey-only sign-in** or a passkey
  second factor signs in with the password alone (or with core's two-factor code where it
  applies). Desk tells System Managers which setting to fix.
- A `host_name` with a tab or line break inside it (`https://erp.exa<TAB>mple.com`) no longer counts
  as the site's address; 15.0.10 and 16.0.10 read it with the tab dropped. Fix `host_name`, or list
  the site's origin under **Passkey Origins**: until then, a site whose only origin it was has
  passkeys off.
- A confirmation controller's `passwordError(message)` now also gets the lockout, an action that
  needs a passkey, password re-authentication turned off, and a 429, each with its own message. A
  custom controller that shows its own "wrong password" text should show `message` instead (see
  `docs/custom-ui.md`).
- A sign-in also ignores any other stored **Passkey Origins** or **Trusted App Origins** line a save
  would refuse, for example `http://localhost` once `developer_mode` is off, or an origin outside the
  RP ID; 15.0.10 and 16.0.10 trusted such lines as typed.
- The enforcement preview's two daily jobs (`passkeys.boot.refresh_enforcement_preview`,
  `passkeys.boot.prune_enforcement_previews`) and the form endpoints
  `recalculate_enforcement_preview` and `get_enforcement_preview` are removed; `bench migrate` drops
  the job rows. Nothing to do unless a script called those endpoints: the form now counts in the
  request (`count_enforcement_draft`).
- A `@passkey_protected` action is at most 140 characters: a longer one raises `ValueError` when its
  module is imported. Shorten the action; a grant is bound to the new name.
- `frappe.passkeys.manage.openManagerDialog()` is deprecated and logs a console warning; it goes in
  the next release that raises the middle number (see Deprecated).
- A WebAuthn Credential save now changes only **Label** and **Enabled**. A script that changed
  another field through a document save (`doc.save()`, `frappe.client.set_value`, `/api/resource`)
  is refused, or for the counter, backup state, user verification, flag and last use, has no effect;
  such a repair is a console write (`frappe.db.set_value`), as in `docs/recovery.md`.
  Merging a user who has passkeys into another user is refused: delete the source user's passkeys
  first. The merge deletes the source's WebAuthn User Handle, and is refused while that has
  Passkey-only sign-in on.
- A forced password-reset link that a sign-in from the password alone handed out before this
  release, to a passkey holder or a Passkey-only user, stays usable until it expires (never, while
  **Reset Password Link Expiry Duration** is 0). To end those, clear those users' pending reset
  links in the console (`frappe.db.set_value("User", user, "reset_password_key", "")`, then
  `frappe.db.commit()`), or wait for the expiry.

### Added

- Desk's user menu has **My Passkeys** again, opening your own User form at its Passkeys section: on
  Frappe v16, **My Settings** opens a dialog without passkeys. (Frappe v15 doesn't add an app's menu
  items; its **My Settings** opens that form.) My Account (`/me`) lists **Passkeys**, so portal users
  can find their passkeys after dismissing the reminder. Dismissing the reminder, on Desk or the
  website, now says where to add a passkey later.
- The Passkeys section of another user's User record now offers **Allow password sign-in again**
  (for a passkey-only user) and **Disable** on each enabled passkey, so a lost device can be handled
  from one page. Screen readers hear each Disable button with its passkey's name. Turning passkey-only
  sign-in off is recorded in the Activity Log (`passkeys:passkey_only_cleared`).

### Changed

- Passkey Settings counts who a policy covers when the form opens, after each save and on **Count
  again**, not in a background job: the count shows at once, even with the workers down or busy, and
  the save itself never runs or waits for it. After a save, the old policy's count is not shown. **Not counted yet**, the two daily jobs and the form's preview endpoints are gone.
- The count's **Recalculate** button is now **Count again**, and when only System Managers are
  covered, a line under the count says 'Always require a passkey from System Managers' is why.
- Closing the passkey prompt in **Confirm it's you**, on Desk and the website, no longer ends the
  confirmation: the dialog says no passkey was used and offers its choices again, and its password
  step offers **Use a passkey instead**. A custom confirm controller opts in with the new optional
  `promptClosed`; `chooseMethod` can then run again in one confirmation (custom-ui.md).
- Under the default **Device cannot create a passkey** (Degrade to Nudge), each use of **I can't set
  one up here** on the required prompt is now recorded in the Activity Log
  (`passkeys:enforce_incapable_device`), at most once a day per browser tab; no email is sent. The
  **Skips allowed** and **Device cannot create a passkey** descriptions say so. Under Block + Notify
  Admin the report is now sent once a day per browser tab instead of once per page, and again after
  a switch from Degrade to Nudge.
- On the Enrollment tab, **Always require a passkey from System Managers** now comes first and the
  scope below it reads **Also require a passkey from**, so a default site no longer reads "No one"
  while System Managers are required. Who is asked doesn't change.
- Saving Passkey Settings no longer opens a dialog that repeats the form's warnings; the warnings stay
  on the form while you edit.
- A wrong password in the confirmation dialog, on Desk and the website, is shown in red and marks
  the field invalid (`aria-invalid`); progress text stays grey.
- On a phone, the Desk passkey prompts stack full-width buttons with the main action on top. The
  website reminder's buttons no longer touch, and the security-posture card gives its text the
  card's width, with its button underneath.
- My Passkeys on the website no longer shows a **Reload** button beside **Add a passkey**; the list
  already refreshes after every change made on the page, so reload the page for changes made elsewhere.
- Screen text uses one word per idea: *add* a passkey, *covered* people, and the *passkey
  requirement* (CONTRIBUTING.md, "Words on screen"). The Passkey Settings descriptions are rewritten
  in plain words. The two-factor warning links to System Settings, and its save refusal says how to
  fix it. The page status while a passkey is checked says "Signing you in…".
- The confirmation before changing your passkeys is headed "Change your passkeys" and says "To keep
  your account safe, confirm it's you before changing your passkeys." instead of "This sign-in hasn't
  been strongly verified recently". The action name `passkeys.manage` is unchanged.
- The password step after a passkey sign-in is titled "One more step for this passkey" and says why it
  asks: the passkey was saved without a fingerprint, face or PIN check, and after this one password the
  passkey alone signs you in.
- The two-step sign-in dialog offers **Use a passkey** first and ends with **Cancel sign-in**, after
  **Use a verification code instead**.
- On another user's User record, **Exempt from the passkey requirement** is no longer the main
  button and asks before it takes effect ("Stop requiring a passkey?"); removing an exemption, which
  strengthens the account, doesn't ask. Both buttons are secondary and spaced apart.
- On screen, the passkey requirement uses one set of words. The prompt is "Add a passkey to your account", its
  body says whether it can still be put off, and "Remind me later" counts **skips**. The setting
  **Grace sign-ins** is now **Skips allowed**, and its description, the scope's and the incapable
  device's say that the password still signs people in and what "I can't set one up here" does
  under Degrade to Nudge. The User record's section is "Passkey requirement" (Skips used, Reset
  skips). Under Block + Notify Admin, the escape now says "Ask your administrator for help" and that
  it was recorded, instead of "finish signing in" to someone already signed in. Stored values and
  field names are unchanged. The System Managers' email about a user whose device can't add a
  passkey uses the same words too: its subject is now "A user can't add a passkey for the passkey
  requirement" (it was "A user cannot satisfy passkey enrollment enforcement"), and it offers an
  exemption or resetting the user's skips.
- One name, **Passkey-only sign-in**, on My Passkeys, its dialogs, the confirmation, the admin's
  WebAuthn User Handle field and the server's messages (it was Passwordless login only, Passkey Only
  Login and passkey-only login). Turning it on asks "Stop using your password?". A confirmation's
  lead is now a sentence whatever the action is called ("Use your passkey to confirm this."). Field,
  endpoint and JavaScript names are unchanged.
- Passkey dialogs on Desk now have Cancel, the confirmation's password step included. Removing a
  passkey and turning on passkey-only sign-in use the red confirm, and on the portal they start on
  Cancel.
- A closed or timed-out passkey prompt on the sign-in page is shown in neutral grey, not red
  (`LOGIN_STATES.cancelled.tone` is now `neutral`, painted as `.passkey-status--neutral`), and points at
  the other ways to sign in on the page. A closed prompt on the portal says no passkey was added.
- The **Notify on Password Fallback** setting is now **Notify on OTP Fallback** and shows only where
  the OTP fallback can be used; it always meant that email.
- After a sign-in with a phone (QR code), portal pages now offer "Add a passkey to this device", as
  Desk does.
- `reauth_password` refusals now carry their message in `_server_messages`.
- A confirmation's passkey prompt errors no longer use sign-in wording; an unexpected error now
  rejects `confirmation_failed` instead of `network`.
- WebAuthn Credential and WebAuthn User Handle records are titled by the passkey's name and the
  user, so phone lists no longer show only IDs.
- A passkey card that can't sync now says **Saved on one device only** (was **This device only**,
  which read as "the device I'm holding"), and a card leaves out the provider line when the provider
  is unknown, as it is for every Apple passkey; `.passkey-card-provider` is then omitted. The rename
  field suggests a name. Adding a second passkey on a device that already holds one now says to use
  another phone or computer, or a security key.

### Deprecated

- `frappe.passkeys.manage.openManagerDialog()` goes in the next release that raises the middle
  version number. Link to `/passkeys`, or call
  `frappe.passkeys.manage.renderCards(container, { root: container })` inside your own dialog.

### Security

- Every guest endpoint's per-address limit is now counted by the app for IPv4 addresses too, as it
  already was for IPv6, with core's limit kept as a second layer, so each limit counts the same on
  v15 and v16.
- A forwarded address that carries a port (`a.b.c.d:port`, `[v6]:port`, as some gateways send it)
  counts as the address, so a new port per connection no longer starts a fresh guest limit.
- The per-login-name counter's cache key no longer grows with the forwarded address: it is a
  fixed-length hash of the address and the name.
- A sign-in trusts a Passkey Origins line only when a save would accept it now. A line saved before
  a config change made it invalid (`http://localhost` once `developer_mode` is off, an origin outside
  a new RP ID's scope), or written straight to the database (a wildcard, a path, plain `http://` on
  another host), is left out of the origins a ceremony accepts, instead of being trusted as typed.
  The site's own `host_name` origin is trusted as before, unless it has a tab or line break inside
  (see Upgrade notes). A save names a refused line as it was typed.
  A Trusted App Origins line a save refuses (anything but `android:apk-key-hash:<hash>`, such as a web
  address written straight to the database) is left out of that list too.
- **Passkey RP ID** must be a host name, by the same rule as a Passkey Origins host. A value with
  markup characters (`& < > " '`), a wildcard, an empty label or an IP address other than
  `127.0.0.1` is refused when it is entered, also with both login modes off, and the refusal no
  longer repeats the value. Underscores (`test_site`), a trailing dot and `localhost` are accepted,
  and an international domain is used in its `xn--` form. With the RP ID blank it is the host of
  `host_name`. A `host_name` with a path or a user name still gives its host, as in 15.0.10 and
  16.0.10, though its address isn't trusted as the site's origin (list that under **Passkey
  Origins**); a bracketed host, a tab inside, a backslash before the path or a port that isn't a
  number gives no RP ID. Spaces
  around it and one trailing slash are tolerated. A name with `ß`, a final `ς` or a zero-width joiner is refused unless it is typed in
  its `xn--` form: Python's encoding turns it into another domain than a browser's (`faß.de` into
  `fass.de`); a capital `Σ` is read as `σ`, as a browser reads it. A stored RP ID that isn't a host name turns passkeys off
  instead of raising an error wherever it is read. A Passkey Origins host that is an IP address other
  than `127.0.0.1` is refused: browsers don't offer passkeys there. The RP-change dialog's "Use …
  anyway" button shows the RP ID as typed on Frappe v15 and v16.
- Exempting a user from passkey enforcement, removing the exemption, and resetting a user's skips
  now write Activity Log events (`passkeys:enforcement_exemption_granted` / `_removed`,
  `passkeys:enforcement_grace_reset`, subject "Passkey skips reset by …").
- The confirmation grant is no longer accepted as a form or query value, so it can't reach a
  protected method's arguments or an access log.
- A passkey's transport hints, which the browser sends unsigned, are stored only as short lowercase
  names (`internal`, `hybrid`, …), at registration and on import, and the upgrade drops anything else
  from stored passkeys. Before, any text the browser sent was stored, where a Desk page could show it
  as markup.
- A passkey's last-use address, and the address in the "passkey added" email, is kept only as an IP
  address: a forwarded `IP:port` keeps the IP, anything else the first `X-Forwarded-For` entry
  carried is left out, and the upgrade does the same to stored values. A registration's client data
  is stored re-encoded from the bytes that were verified. An import stores both the same way, and
  client data that no longer decodes as blank.
- With System Settings **Force User to Reset Password** on, the app's own sign-in steps reset an
  expired password only after every factor: a passkey holder gets the reset after the passkey, in
  place of the session, where before it came after the password alone. The reset link now goes out
  as the site's own Frappe sign-in sends it: emailed to the user from Frappe 16.36, instead of being
  returned in the response. The site's own Frappe sign-in no longer starts a forced reset from the
  password alone for a passkey holder or a Passkey-only user: it answers with the passkey message,
  as does another app's sign-in endpoint that runs the request's login manager's `login()` on a
  request whose session is not that user's (a guest's, another user's or an API key's). A passkey
  holder gets the reset after the passkey; a Passkey-only user signs in with their passkey. On
  Frappe v16 a passkey holder who takes the verification-code fallback with an expired password is
  refused too, after the code: reset that password with Forgot Password.
- A user with **Passkey-only sign-in** on can finish a password reset: the password changes and no
  session starts, as for a passkey second-factor user, and the user signs in with a passkey. Before,
  the reset was refused at its last step and the password stayed unchanged.
- With **Passkey-only sign-in** on and a usable passkey, the password no longer re-authenticates
  or confirms an action (as under **Disable Username/Password Login**): adding or removing a passkey
  takes one of the account's passkeys. Administrator, whom the switch doesn't cover, is unchanged.
- Turning **Passkey-only sign-in** on or off, by the user or by a System Manager (the User record's
  **Allow password sign-in again** included), now emails the user while **Notify on Passkey
  Changes** is on. Turning it on is recorded in the Activity Log too (`passkeys:passkey_only_set`,
  a new event name).
- A WebAuthn Credential save (Desk, `frappe.client.set_value`, `/api/resource`) can change only
  **Label** and **Enabled**; a change to another of the app's fields is refused, where before only the
  identity fields, Backup Eligible and a lower signature counter were. The fields the app writes after
  each use (the counter, backup state, user verification, the flag and last use) keep their stored
  values on a save instead, so a form opened before the passkey was last used still saves.
- Turning a disabled passkey back on now emails its owner (under **Notify on Passkey Changes**) and
  writes an Activity Log row (`passkeys:passkey_enabled`, a new event name).
- Merging a user who has passkeys into another user is refused; before, it was refused only when
  both users had a WebAuthn User Handle, and the source user's passkeys moved to the target. A source
  user without passkeys merges, and its handle is deleted rather than moved, unless it has
  Passkey-only sign-in on: then the merge is refused until that is turned off.
- The credential export that an uninstall writes to the site's private files now has 16 random
  characters in its name after the timestamp, so the name can't be guessed from the uninstall time.
- A site-cache clear no longer resets the app's rate limits or the password-confirmation lock, and
  no longer cancels sign-ins, confirmations and sudo windows under way. They are now kept like the
  OTP-fallback markers; each still expires on its own time, and a Redis flush still removes them.
- A passkey's name keeps no `<` or `>`: registration, rename, the form and import drop them after
  stripping tags, and the upgrade cleans stored names. Before, a tag left open survived the tag
  stripping. Activity Log subjects written before the upgrade are left as they were.
- The well-known documents (`assetlinks.json`, `apple-app-site-association`, `passkey-endpoints`)
  never carry a cookie, so a proxy that caches them can't hand one visitor's session cookie to
  another.
- A confirmation `action` must be one line of printable text: `begin_confirmation` and
  `reauth_password` refuse one with a line break, a tab or another non-printing character, so it
  can't add lines to the `passkeys` audit log.
- The guest translations endpoint now sends the site's Translation rows only for this app's own
  strings. Before, it sent every Translation row of the request language, including other apps'
  custom labels. A site that relied on it to translate other text on the sign-in or portal pages
  sees that text in English.
- A credential import gives a user's passkeys back only to the account they were exported from.
  Before, it gave them to whichever account held the user name at import, such as a User deleted and
  created again under that name, or another User renamed to it, while the app was uninstalled. The
  export now records each user's account creation time; a file written before this release is
  checked against its export time instead, which catches a re-created account but not a renamed one.

### Fixed

- A Passkey Origins line whose host isn't a plain host name is refused with the usual "Invalid passkey
  origin" message, which now says what the host must be, and to type a host with `ß`, `ς` or a
  zero-width joiner in its `xn--` form. That covers an IPv6 or other bracketed
  address, an empty label, `*`, `%`, `\` and every other punctuation mark but `-`, `_` and `.`, a
  character that turns into an empty label, such as `⒈` in `⒈.example.com` (it becomes
  `1..example.com`), and a tab inside the line. Before, some caused
  an internal error on save, and others were saved as an origin no browser sends. Such a line, for example
  `https://*.example.com`, used to save: with a login mode on, a stored one now blocks every Passkey
  Settings save until it is fixed or removed. Turning both modes off still saves, and sign-ins ignore
  the line. The message shows the line escaped, so markup in it is shown, not rendered; so does
  the refusal of a Trusted App Origins line, which now also shows its `android:apk-key-hash:<hash>`.
- The email a passkey holder gets when a sign-in switches to a one-time code no longer says they
  signed in: it goes out when the code step starts, before any code is entered. Its subject is now
  "A sign-in to your account switched to a one-time code" (it was "You signed in with a one-time
  code instead of your passkey"), and it says to change the password if it wasn't them.
- The help under **Passkey-only sign-in** on My Passkeys tells Administrator that the switch doesn't
  cover it, since its password still signs in, below the add-a-second-passkey help while it has
  fewer than two; everyone else sees the usual help. `list_credentials` says so in a new
  `passkey_only_applies` field.
- On Frappe v15 the **Sign in with a passkey** button sits below **Login**, not above it. On v16
  it is drawn as a full-width button like **Login with Email Link**, not as a text link.
- After the passkey prompt that opens with the two-step sign-in dialog closes or is refused, the
  dialog says no passkey was used and how to try again. On the portal, the confirmation's progress
  and failure messages now show inside its dialog, where screen readers hear them, instead of in the
  page's live region that the dialog hides; a finished confirmation clears that region.
- Desk now shows a toast when a passkey is added, renamed or removed, or passkey-only sign-in
  changes, and says when the passkey prompt was closed. Screen readers hear each toast once. The passkey-required prompt shows progress,
  a closed prompt and errors inside itself instead of a message over it.
- Changing the RP ID no longer warns that every passkey stops working when none would. An RP ID
  that doesn't cover the site's address now says that passkeys can't be turned on with it.
- A `host_name` in `site_config.json` that isn't text (a number, say) now counts as unset for
  passkeys, instead of raising an error wherever passkeys read it.
- Disabling a passkey on a site with no outgoing email account no longer shows a red email-setup
  error, and Desk now says the passkey is disabled. The email failure still goes to Error Log.
- With Passkey as Second Factor on, people who share one internet address, such as an office, are
  no longer turned away at busy times. The password step allowed 10 sign-ins a minute per address;
  it now allows 60 a minute per address and 10 a minute per login name at one address. The passkey
  step after the password (`verify_second_factor`) also allows 60 a minute per address, up from 10;
  each sign-in still gets three passkey tries. The login
  page now gets its passkey settings with the page, so a busy minute can no longer drop the passkey
  step and leave an enrolled user's password refused. A login page rendered without them (another
  base template, or an app that replaces the page's boot data) still asks for them as before.
- Error Log rows for failures while loading Desk or a page, and the one-time note that the app has
  gone dormant are now kept; the request's rollback used to
  discard them. They appear after up to 15 minutes, once the scheduler runs, like Frappe's own
  error snapshots.
- Behind a proxy that forwards the client address with a port (`1.2.3.4:5678`), passkey sign-in no
  longer fails with a server error.
- A failed publication of a `@passkey_protected` action's policy to the cache is now logged to
  `logs/passkeys.log`; it was written to Error Log, where the request's rollback discarded it.
- A request refused because the page's address isn't a configured origin is now a warning in
  `logs/passkeys.log` (`request host not in configured origins: …`, the origin cut to 200
  characters), not an Error Log row (`passkeys: request host not in configured origins`), so guest
  requests can't fill Error Log. The request is refused as before.
- A failed passkey confirmation or registration now always answers `CeremonyFailed`; some failures
  returned internal error names such as `SignCounterViolation`. A registration whose attestation
  can't be parsed answers `CeremonyFailed` too, instead of a server error and an Error Log row; when
  the error isn't one of the WebAuthn library's own refusals, a warning with its traceback goes to
  `logs/passkeys.log` (`registration verify raised a non-WebAuthn error`).
- `set_passkey_only_login` treated the form value `enabled=true` as off; it now reads the
  documented boolean forms and refuses anything else.
- A credential import that fails part-way now restores nothing; it used to leave the passkeys it
  had restored in the open console transaction.
- The security posture names the actual reason passkeys are off on a site with no RP ID or no
  origin inside it.
- On a site with passkey second factor, a password that starts or ends with a space now signs in.
  Before, the app trimmed it, so the check failed.
- Confirming an action with your password now says why it was refused (too many attempts, or the
  action needs a passkey). Before, it always said the password was wrong, even during the
  15-minute lockout.
- `frappe.passkeys.call`/`confirm` reject with `network`, and
  `headless.register`/`listCredentials`/`renameCredential` with their documented codes, when the
  server can't be reached. Before, some steps rejected with the browser's raw error.
- On the sign-in page, a passkey sign-in that can't start, or a password step-up that expired, now
  shows a message. Before, nothing changed on screen.
- The sign-in dialogs' close button now reads "Cancel", and "Verifying…" is no longer shown in red.
- Screen readers now hear a sign-in or confirmation dialog's error once. Before, it was also copied
  to the page's announcement region.
- The portal's passkey-required prompt now shows progress and errors inside the prompt. Before, a
  failed add showed nothing there.
- On the portal, closing your device's prompt while adding a passkey no longer says "Couldn't add a
  passkey"; other failures now say why.
- The passkey list no longer stays on "Loading your passkeys…" when the server can't be reached,
  and renaming a passkey in Desk now says when it failed, with the server's reason.
- Portal pages now publish `frappe.ui.passkey.confirm` and `.call`, as Custom UI documents.
- Passkey Settings no longer says an empty "Selected roles" list applies to nobody while "Always
  require a passkey from System Managers" is on; System Managers are still required.
- Deleting a User who has passkeys with the User form's Delete All linked documents no longer fails
  or removes one passkey per try without a record: revoking a passkey now ends its owner's sessions
  once the change is saved, not part-way through it. If that sign-out fails, it is reported as
  incomplete, and an error in the sign-out's own steps never stops other work that runs once the
  change is saved. A deadlock while ending a session, or an error from other work that ending one
  runs, rolls back the whole transaction, which, as any rollback does, drops the work still waiting
  to run.
- Disabling or deleting a passkey in Desk, Remove stale passkeys, deleting or merging a User, and
  turning on Passkey-only sign-in on a WebAuthn User Handle no longer deadlock with a sign-in, a
  registration or a passkey change on the same account. A Desk delete that meets such a change is
  refused with a message to try again.
- A passkey restored from Deleted Document, or added in Desk or through the REST API, now emails its
  owner and writes `passkeys:passkey_enabled` or `passkeys:passkey_added`, as a re-enable or a
  registration does.
- Renaming a passkey on My Passkeys is now saved like a Desk edit: the passkey's history records it,
  and Webhooks, Notifications and other apps' document events on WebAuthn Credential see it.
- On Frappe v16 and later, Sign out on a website page's required-passkey prompt signs you out; it
  showed Not Permitted and left you signed in.
- A request whose Activity Log row or email deadlocks now fails as a whole and can be retried;
  before, it answered as done though the database had rolled back its changes (for example, an added
  passkey that wasn't saved). So when two users report at the same moment that their device can't
  create a passkey, neither report is lost: one that the database had to roll back now fails, and
  the user's next try sends it, where before it answered as sent with no Activity Log row and no
  email to the System Managers.
- "Remind me later" spends at most one skip per sign-in even after the cache restarts or evicts: the
  sessions that spent one are kept with the skip count in the database, not in the cache. A session
  that spent a skip just before the upgrade can spend one more.
- A `@passkey_protected` method with a typed bound parameter now accepts its grant. A grant binds
  each value as Frappe writes it in JSON, so a `float` parameter matches a whole number sent from
  the browser (`250`), and a `date`, `datetime`, `time` or `Decimal` parameter no longer fails with
  a server error. A `Decimal` binds its exact value; one outside the float range, or neither whole
  nor the shortest form of a float (`1e-400`, `Infinity`), is refused as malformed.
- A credential, a confirmation parameter (sent to `begin_confirmation` or bound by
  `@passkey_protected`) or an enforcement draft nested too deeply to parse or encode is refused like
  any other malformed one, instead of failing with a server error. So is a confirmation parameter
  holding a lone surrogate or a value with no JSON form (an `Enum`).
- `begin_confirmation` and `reauth_password` refuse an `action` longer than 140 characters and a
  payload fingerprint that is not the 64 lowercase hex digits the server issued, before storing
  anything; before, a value of any length was stored for up to three minutes. `@passkey_protected`
  refuses a longer action when it decorates the method, with a `ValueError` that names the limit.

### Documentation

- The operations guide no longer describes patching Frappe core to turn off passwords site-wide.
  The per-account lever is [Passkey-only sign-in](docs/configuration.md#per-user-passkey-only-sign-in).
- The incident-response guide now says that with Hard-fail on Sign Count Regression on, a lower
  counter is refused without flagging the passkey or emailing its owner.
- The configuration guide now says that Frappe's website page cache can serve a cached page to a
  signed-in user without the enrollment nudge or the passkey-required prompt, and which pages still
  show them.

### Maintenance

- The release steps now include an audit of the exact release commits before the release push; only
  their CI sits between the push and the tag.
- A server test now keeps the Frappe floors in the docs, and each release commit's Frappe range,
  equal to the ones install enforces.
- A server test now checks that a `@passkey_protected` action that fails still spends its grant:
  one passkey gesture is one attempt.
- Server tests now check that the passkey-setup step and the OTP fallback refuse a request
  without the sign-in's binder cookie, so a page on another site can't finish either one.
- Server tests now check what Hard-fail on Sign Count Regression does at passkey sign-in, the second
  factor and confirmation, and that an equal non-zero counter is refused whatever the setting.
- Server tests now check, at every passkey sign-in, confirmation and registration, that an
  assertion or new passkey made on a sibling subdomain or for another RP ID is refused, even when
  `Host` and `X-Forwarded-Host` name it.
- A server test now covers the deterministic-cookie hook on production sites, where it must do
  nothing.
- A browser test now walks the Quickstart on Frappe 15 and 16 on every CI run: on shipped
  defaults it turns on Login with Passkey, adds a passkey from the Desk prompt, logs out and signs
  in with it, so the guide and the screens can't drift apart.
- The server tests are shorter and check more: every app endpoint is now checked to refuse once
  core serves passkeys, every test-helper endpoint is checked to refuse outside a test site,
  settings and test users are arranged with one helper that restores them, and one command resets
  every rate limit between browser tests.

## [15.0.10] / [16.0.10] — 2026-11-27

### Upgrade notes

- `frappe.passkeys.call` now shows the messages a protected method sends with `frappe.msgprint`
  when it succeeds: on Desk as `frappe.call` does, on the portal pages in a dialog. If your page
  already shows that message itself, it now appears twice: remove one.

### Added

- A custom confirmation dialog can now cancel after the user has chosen a passkey or while a
  password is checked: `chooseMethod` and `collectPassword` get a `cancel()` to call when the dialog
  closes, and the passkey prompt the user's choice opens gets `{ signal }`, as the one the engine
  opens by itself already did ([Custom UI](docs/custom-ui.md)). A dialog that doesn't call
  `cancel()` works as before.
- [Get alerts on passkey events](docs/operations.md#get-alerts-on-passkey-events): a Frappe Webhook
  can send every passkey change and risk event to a chat, paging or SIEM endpoint as it happens,
  with no code. The guide gives the Webhook's settings, condition and payload.
- The docs site has an [llms.txt](https://andrometiq.github.io/frappe-passkeys/llms.txt): a short
  index a coding agent can read, with a link to the Markdown of every docs page.

### Changed

- `frappe.passkeys.call` shows the messages a method sends with `frappe.msgprint` when it succeeds:
  on Desk as `frappe.call` does, on the portal pages in a dialog. A custom confirmation dialog gets
  them through `createConfirmEngine({..., onServerMessages})` ([Custom UI](docs/custom-ui.md)).

### Fixed

- When a passkey you remove can't sign out every session on the account, you now see the warning
  that some sessions may still be signed in: Desk shows it as Frappe's orange message, the
  `/passkeys` page in a dialog. Before, the passkey list just updated.
- If the sign-out fails part-way while a passkey is disabled or deleted (for example, one of the
  owner's sessions can't be ended), the app still ends the others, emails the owner and reports the
  sign-out as incomplete: the warning, the `passkeys:sign_out_incomplete` risk event and the System
  Managers' email. Before, the passkey was revoked but Desk showed an error, and the owner's email
  and its Activity Log row were lost. A session that can't be ended is tried once and logged
  (`passkeys: ending a session failed`); the
  [recovery steps](docs/recovery.md#someone-may-be-using-the-account-right-now) say how to end it.
- Passkey Settings saves with both login modes off after a site config change made a saved origin
  invalid (for example `http://localhost` once `developer_mode` is off, or an origin outside a new
  `host_name`'s RP scope). Before, every save was refused, turning passkeys off included. Changing
  the RP settings or turning a mode on still checks every origin.
- When the site doesn't answer while it checks the passkey asked for after the password, the dialog
  no longer says "Verifying…" for good: after 30 seconds the page stops waiting, says "Verifying
  took too long. Try again.", and you can try again or close the dialog. If this browser was
  already signed in by then, the page takes you in.
- "Finish setting up this passkey" says "Verifying…" while your password is checked, and "Not now",
  Esc and a second Confirm do nothing until the check ends or 30 seconds pass. Before, "Not now"
  closed the dialog while the sign-in carried on. A wrong password now says so in the dialog.
- Closing a "Confirm it's you" dialog after choosing "Confirm with passkey" (Esc, its close or
  Cancel button, or a Desk route change) now cancels it: the passkey prompt closes, nothing more is
  sent, and the action doesn't run. Closing it while your password is checked cancels too, both
  after "Use your password instead" and when the dialog asks only for your password. Before, a
  passkey used after the dialog had closed still confirmed the action, and a password check that
  finished after it still ran the action or, if the password was wrong, opened the dialog again.

### Maintenance

- The translation template (`passkeys/locale/main.pot`) now has the screen text of the sign-in page,
  the `/passkeys` page, the Desk passkey cards, prompts and RP alert, the Passkey Settings banners
  and the confirmation dialogs: 189 more strings, so translators can translate them. Before, it had
  only the server-side strings and a few from Passkey Settings.
- The Passkey Settings enforcement-count endpoints check that the caller is a System Manager before
  reading the request, and answer input of the wrong type with their own errors.

## [15.0.9] / [16.0.9] — 2026-11-24

### Upgrade notes

- A user signed in during the update may be asked to confirm it's them once more before managing
  passkeys or confirming an action.
- Disabling or deleting a passkey now signs its owner out: everywhere when it's someone else's,
  everywhere but the session in use when it's your own. "Remove stale passkeys" signs nobody out.

### Added

- A [Quickstart](docs/quickstart.md): five steps from install to your first passkey sign-in.
- Each Passkey Settings tab has a "Learn more" link to its part of the settings guide.
- A [Glossary](docs/glossary.md) of the words the settings and docs use.
- [Using passkeys](docs/using-passkeys.md), a page to send your users, and a
  [Troubleshooting](docs/troubleshooting.md) page keyed by the messages people see.
- System Managers now see new releases of this app in Frappe's update notice.
- [RELEASES.md](RELEASES.md): which line to install, what a version number means, and what counts as
  public API. SECURITY.md says how fast high and critical issues are fixed and what isn't a
  vulnerability.
- Every docs page links to the bug-report form.
- Before you save a change to who must use a passkey, Passkey Settings shows how many users without
  one it would affect. Saving never waits for this count, and it stays quick on sites with tens of
  thousands of users.
- In Chrome 149 and later, the first click on "Sign in with a passkey" shows the passkeys saved on
  that device; with none there, the usual prompt with the phone and security-key options opens in
  the same click.
- Custom confirmation dialogs: `createConfirmEngine({..., promptWithDialog: true})` opens the passkey
  prompt with the dialog when the page had a click or key press in the last few seconds, as the desk
  and portal dialogs now do ([Custom UI](docs/custom-ui.md)).
  `detectCapabilities()` also reports `immediateGet`.

### Changed

- On a new install, Passkey Settings shows one line, "Passkeys are off. To turn them on, follow the
  Quickstart.", instead of three stacked notices, a security-posture card and a pop-up on save.
- The "passkey removed" email says who removed it and asks the user to delete it from their phone,
  computer or password manager too.
- When `host_name` is set, passkey emails name its address instead of the server's internal site
  name.
- The flagged-passkey email says it plainly: the passkey may have been copied, and what to do.
- The "passkey added" email says when the browser saved the passkey on its own after a password
  sign-in, and the added and flagged emails say where to remove a passkey: the My Passkeys page.
- Disabling or deleting a passkey signs its owner out for good, so a lost or stolen device loses
  its session ([details](docs/recovery.md#someone-may-be-using-the-account-right-now)); "Remove
  stale passkeys" signs nobody out. If the sign-out can't be completed (for example, the site cache
  is down), the System Managers are emailed and a `passkeys:sign_out_incomplete` risk event is
  recorded.
- The Remove passkey dialog says your other devices will be signed out.
- When a passkey is asked for after the password, its prompt opens by itself; "Use a passkey" is
  still there if it doesn't. Closing the dialog closes the prompt; once your passkey is being
  checked, the dialog says "Verifying…" and stays open until the check finishes.
- Confirming an action, or confirming it's you before managing passkeys, opens the passkey prompt
  with the dialog when you clicked or pressed a key on the page in the last few seconds, as when
  your click started it. The dialog still shows what you're confirming, and its other options stay.
- Trying a passkey sign-in again after a cancelled or failed one opens the prompt straight away.

### Security

- Session ids are no longer kept in the app's Redis data, so a backup or monitoring tool can't see
  them.
- With Conditional Create off, the server now refuses a passkey the browser tries to save on its
  own; before, only the browser checked the setting.

### Fixed

- With passkey sign-in and the passkey second factor both on, Chrome and other Chromium browsers now
  open the passkey prompt asked for after the password; before, they refused it and "Use a passkey"
  said it couldn't reach the passkey service.
- Passkey Settings no longer fails silently on Save when the app's files didn't load in the browser
  (for example a deploy that didn't publish them): the form says so and what to run, and won't turn
  passkeys on until they load; turning them off still saves. The User form no longer shows an
  error then either; its Passkeys section just stays hidden.
- A flagged passkey's card no longer says it was disabled: flagging never disables a passkey.
- An out-of-range number in Passkey Settings names the setting exactly as the form labels it.
- Passkey cards show short provider names (one provider's name was a long description with a web
  link), and Desk and the `/passkeys` page pick up new provider names right after an app update.
- Trusted App Origins help links to the mobile apps guide and shows its whole text.
- Saving an RP ID change now finishes after you confirm "Change the RP ID?"; you no longer click
  Save twice.
- Links in Passkey Settings ("Learn more", links in notices) are underlined so they read as links.
- Change emails: a passkey name containing `<` or `&` shows as typed, a passkey with no name is
  named by its ID, and the added email's IP address sits inside its sentence and is escaped.
- "No Relying Party ID" (the Passkey Settings notice and the Save refusal) says where Passkey RP ID
  is (the Relying Party tab) and, if you just set host_name, to wait a minute and save again.
- A host_name ending in a slash (`https://erp.example.com/`) counts as the site's address:
  passkeys turn on without listing it under Passkey Origins, and emails name it.
- On a phone, a flagged passkey's warning uses the card's full width instead of a narrow column.
- The Trusted App Origins error gives the same iOS advice as the field's help.
- Docs: the login lock is per user and per IP address (not "IP-based"), and passkey sign-in doesn't
  count toward it; the security guide names the real System Settings option to turn off.

### Maintenance

- Weekly grouped update PRs for GitHub Actions, pre-commit and Python, only for releases at least 7
  days old.
- Bug report and feature request forms; security reports go to the private form.
- pre-commit now checks the YAML under `.github/`.
- CodeQL code scanning for Python and JavaScript on every push and pull request.
- A server test keeps the reference docs in step with the code: every Passkey Settings field needs a
  row in the configuration guide (the five mobile-app fields now have one), and every error type a
  client can receive needs an entry in the REST API reference.
- A translation template (`passkeys/locale/main.pot`) for the server-side strings, so translators
  can start.
- A server test and a release check hold every release to the public-API promise in RELEASES.md.

## [15.0.8] / [16.0.8] — 2026-11-16

### Upgrade notes

- Optional: add the one-time reverse-proxy rule for `/.well-known/passkey-endpoints` if you want
  password managers to find the passkey page (`docs/install.md`).
- Custom UIs that read `credentialViewModel(cred).badge` must handle `null` (see Changed).
- Nothing to do for the settings form: the Mobile Apps fields moved into a folded section on the
  Relying Party tab, and one notification setting was renamed by what it does (see Changed).

### Added

- `/.well-known/passkey-endpoints` (W3C Passkey Endpoints, a Working Draft): while a passkey login
  mode is on, password managers can send users straight to `/passkeys` to add or manage a passkey.
  The URLs come from pinned configuration. It needs a one-time reverse-proxy rule on the RP ID host
  (`docs/install.md`).
- Passkey Settings keeps a history: each change shows in the form's timeline with who made it,
  when, and the old and new value.

### Changed

- Passkey cards (the `/passkeys` page and Desk) say "Synced" for a backed-up passkey and "This
  device only" for one that cannot be backed up; a passkey that could sync but has not yet shows
  neither, instead of the old "Device-bound".
- For custom UIs: `credentialViewModel(cred).badge` is now `null` when neither label applies, so
  check it before reading `badge.key` or `badge.synced`. If you list credentials yourself, also
  select `backup_eligible` (`docs/custom-ui.md`).
- Passkey Settings shows a setting only when it can apply: OTP fallback with Passkey as Second
  Factor, the first passkey after an email-link or social sign-in with Login with Passkey, and the
  Mobile Apps fields as a folded section on the Relying Party tab that opens once one is set.
  "Notify on Password Login by Passkey Holder" is now "Log password sign-ins by passkey holders"
  (it records a risk event and emails no one), and warnings name each setting as the form labels it.
- Passkey cards name 46 more providers and security keys: the provider list is refreshed to
  upstream's 2026-11-15 version, and release builds now fail when it falls more than 30 days behind.

### Security

- Passwordless passkey sign-in is limited per IP address and no longer follows core's
  wrong-password lockout: wrong passwords can't lock a user out of passwordless passkey sign-in,
  and a passkey sign-in no longer resets the count a password guesser is held to. The password
  steps keep core's lock: the second factor, and the one-time password check that sets up a
  passkey enrolled without user verification for passwordless use.

### Fixed

- On Frappe v15 and v16, disabling or deleting another user no longer ends the acting
  administrator's own re-authentication (sudo) window, so their next passkey change does not ask
  them to confirm again. Signing out still ends it.

### Documentation

- Revoking, disabling or deleting a passkey does not end the user's existing sessions; operations
  and recovery docs give the Desk step (and the console line) that signs the user out everywhere.
- Synced passkeys are AAL2-class under NIST SP 800-63B-4 and the app does not restrict credential
  type; a passkey sign-in proves identity only, and roles still come from the User record, also on
  LDAP and social-login sites.

### Tests

- Regressions for bug classes other passkey implementations hit: a disabled credential cannot sign
  in, finish a second factor or confirm an action; each ceremony state is consumed only by its own
  ceremony type; a completed second-factor state or uv-setup record cannot be replayed; and each
  guest ceremony endpoint is limited per IP address.
- One passkey assertion cannot serve as both factors of a sign-in: the second factor takes only
  the state of its own flow's password check, and a passwordless sign-in never takes a second-factor
  step. The well-known documents are pinned as guest `GET` endpoints.

## [15.0.7] / [16.0.7] — 2026-10-23

### Added

- Stale-passkey cards and enrollment guidance, a visible/filterable credential RP ID, and a
  System Manager Desk alert for RP/address mismatches and unavailable passkey paths.
- RP-change impact counts and guarded bulk removal of stale, unflagged credentials in settings.
  The APIs expose the operational site RP and each credential's stale/usable status.

### Changed

- Login, confirmation, enrollment counts and last-passkey guards use enabled credentials made for
  the operational site RP. Stale-only users return to password/core OTP where allowed; the OAuth
  password grant follows the same rule. Site-wide password disable remains enforced.
- RP changes retain credential rows: reverting the RP and origins restores retained enabled
  passkeys. A surviving mobile-app path keeps passkey requirements active even without web access.

### Security

- Refuse OAuth password-grant bearer-token insertion for users with a usable passkey and
  passkey-only or passkey-second-factor requirements, and sites with password login disabled. This
  closes the bypass on older supported Frappe versions whose OAuth password validator skips the final login veto.

### Fixed

- RP/address mismatches with no operational path no longer trap users behind unusable passkey
  requirements or write an Error Log on each login-page view. Existing stale credentials are
  refused distinctly from unknown credentials, so browsers are not told to forget them.
- Ceremonies re-check the RP before creating a credential, session or confirmation grant;
  second-factor RP changes do not re-arm. Signals use the response RP and only its usable keys,
  and are suppressed when no operational RP exists.
- The login and portal page scripts no longer leak onto other pages served by the same worker.
  They were appended to Frappe's cached page-asset lists in place; on a signed-in page the leaked
  login script could clear the session cookie.
- Guest endpoints share an IPv6 /64 rate limit, preventing address rotation within that subnet
  from bypassing the app limit while retaining full IPs in audit records.
- Email identifiers are trimmed and lowercased before password authentication; username aliases
  and `Administrator` retain their case.
- Passkey Settings rejects negative or excessive integer values, including re-authentication
  windows longer than one hour.

### Tests

- Added correct-password regressions for the core login API, `cmd=login`, and OAuth
  password-grant token insertion. These must pass on every supported Frappe revision.

## [15.0.6] / [16.0.6] — 2026-10-20

### Fixed

- Saving Passkey Settings no longer fails when the job queue is full; Recalculate reports when
  the enforcement preview recount cannot start.
- Deleting a WebAuthn User Handle now requires removing the user's passkeys first, including
  disabled passkeys, so existing passkeys cannot lose their passwordless login identity.
- System Manager desk loads no longer scan every user. The settings enforcement preview is
  counted in the background (after a save, daily, or on **Recalculate**) and cached for the saved
  policy with the time counting started; the open form picks up the new count. A recount that
  started earlier never replaces a newer one.
- Sites set up before 15.0.0 could not save Passkey Settings: the old "All Users" scope value is no
  longer an option, so "Require a passkey from" showed blank. A patch maps the old enrollment
  policy to the new settings, clears the System Manager enforcement flag for non-enforcing
  policies, and carries over exemptions from the old Passkey Enforcement Exempt role.
- Changing or clearing the RP ID asks for confirmation once, when you leave the field or save, instead of on
  every keystroke.

### Added

- The app's logo and colour show in Frappe's About dialog (v16+). Passkeys does not add a tile to
  the apps screen.

### Changed

- Verified against current Frappe develop: its hashed session ids, the new Activity Log store and
  the Frappe fix that ignores a client-sent `validate_rename`.
- The README, `docs/install.md` and `SECURITY.md` now state what CI runs on every release line and
  what the daily upstream run checks, in place of general advice to validate on staging. Rollout
  steps stay in `docs/operations.md`. Vulnerability reports go straight to GitHub's private
  reporting form; the public-issue fallback is gone.

## [15.0.5] / [16.0.5] — 2026-09-30

### Security

- An impersonated session is now read-only for passkeys. Renaming or removing a passkey, the
  passkey-only switch, confirmations, password re-auth, `@passkey_protected` actions, the
  enrollment nudge and enforcement events, and the per-user exemption and grace reset all refuse
  it, as registration already did, with a new typed error, `ImpersonatedSessionRefused` (403, a
  `PermissionError`; registration used to raise a plain `PermissionError`), which the client maps
  to `impersonated_session`. An impersonated write no longer spends the user's nudge prompts, grace
  logins or rate limits, and a known or reset password can no longer open a management window from
  that session.
- The passkey DocTypes (WebAuthn Credential, WebAuthn User Handle, Passkey Settings and its
  enforcement roles) refuse an impersonated session in their controllers, with the same error, on
  insert, save, delete (the Passkey Settings Single included), rename (`validate_rename=false`
  included) and v16 discard, whoever is impersonated, the Administrator included. The lock prevents
  accidental or hidden changes while impersonating; it is not a boundary against a determined
  administrator. `docs/security.md` lists what it leaves out by design: a normal sign-in with a
  known or reset password or an API key, background bulk jobs, comments, tags, shares and other
  metadata on passkey records, and User deletes and renames.

### Changed

- The boot payload carries `impersonated`. The Desk and portal show an impersonated user's
  passkeys read-only, with no enrollment nudge or enforcement gate, and the User form hides its
  enforcement recovery buttons and credential-list link.
- A confirmation the server refuses to start now shows the server's reason
  (`confirmation_failed`) instead of "Couldn't reach the confirmation service".
- Each release line's `pyproject.toml` declares only its own Frappe range, as the Frappe Cloud
  Marketplace requires: `>=15.108.0,<16.0.0` on `version-15` and `>=16.18.3,<17.0.0` on
  `version-16`. `develop` keeps `>=15.108.0,<18.0.0`.

## [15.0.4] / [16.0.4] — 2026-09-29

### Fixed

- Enabling a login mode on a site without an `encryption_key` no longer fails: like Frappe core,
  the app now creates and saves the key on first need. An empty key entry is still refused, and
  credential exports still require the original key.

### Changed

- The app's contact email is hello@andrometiq.com.
- Passkey Settings: "Allow First Enrollment on Weak Login" is now "Allow First Passkey After
  Email-Link or Social Sign-in", with help text that lists the sign-ins it covers; the
  Re-authentication Window help text no longer says "sudo gate".
- The setting's field is renamed from `passkey_allow_first_enrollment_on_weak_login` to
  `passkey_allow_first_enrollment_on_external_login`; a patch carries each site's value over on
  migrate. Code that reads the old field name must switch to the new one. The matching risk event
  is now `passkeys:external_login_enrollment` (was `passkeys:weak_login_enrollment`). A user
  signed in by email link or social login within the ten minutes before the upgrade may need to
  sign in again to add a first passkey.

## [15.0.3] / [16.0.3] — 2026-09-27

### Changed

- The "Why passkeys are safer" explainer's final address is
  https://andrometiq.com/software/passkey/why-passkeys-are-safer/; the security-posture panel, the
  README and the docs link there, and the old GitHub Pages address redirects to it.

## [15.0.2] / [16.0.2] — 2026-09-26

### Changed

- The dependency probe documents why its fixed child-process import is safe, with a rule-specific
  suppression for the Frappe Cloud Marketplace security scan; no behaviour change.
- The "Why passkeys are safer" link in the security-posture panel points to the product page,
  https://andrometiq.com/software/passkey/, and the old GitHub Pages address redirects there.

## [15.0.1] / [16.0.1] — 2026-09-26

### Fixed

- OTP fallback now completes on the stock login page: its single-use marker survives core's
  site-cache clear when the OTP submission omits `usr`.
- Expired action confirmations show the timeout message instead of a passkey verification failure.
- Last-passkey refusals name the setting that blocks removal or disabling (the per-user Passkey
  Only Login flag or site-wide Disable Username/Password Login) and the fix that satisfies it.
- Protected app actions use action-neutral browser-session and confirmation prompts; management
  gates keep their management wording.

### Documentation

- Custom UI, REST, security, operations, recovery, configuration and mobile-app docs filled in
  where a docs-only integration hit gaps: CSRF on authenticated `www` pages, the stock enrollment
  gate on custom pages, the autofill `uv_setup_required` branch, helper return shapes, the
  passkey-only floors, System Manager read paths, and a GET-based association-file check.

## [15.0.0] / [16.0.0] — 2026-09-24 — First public release

### Added

- Passwordless sign-in with discoverable passkeys: username-field autofill (conditional UI), a
  "Sign in with a passkey" button, and cross-device sign-in by QR code.
- Passkey as a second factor after the password, in Frappe's own two-factor flow, with an optional
  one-time-code fallback.
- `@passkey_protected` for any whitelisted method: a single-use confirmation grant bound to the
  user, session, action and the arguments listed in `bind_params`. A passkey is required unless an
  action opts in with `allow_password_fallback=True`. `allow_sudo_window=True` (off by default) lets
  a live management sudo window satisfy the gate with no new gesture. Dialogs show an explicit action
  label and only the parameters declared safe to display.
- Enrollment nudges with a prompt cap and cooldown, and a post-login requirement for no one,
  selected roles, or all users. System Managers can be required on top of that scope. A blank
  start date means immediately; before the date, in-scope users are nudged. Everyone outside
  the scope is nudged or left alone. Grace sign-ins, per-user exemptions and an admin grace
  reset are included. Phone and QR enrollment is always offered.
- Self-service management at `/passkeys` and on the User form, including a per-user passkey-only
  sign-in switch.
- A security-posture panel on Passkey Settings, console recovery commands, and site-bound,
  HMAC-signed credential export and restore.
- Android Digital Asset Links and iOS `apple-app-site-association` files for native apps.
- The `frappe.passkeys.headless` JavaScript API and documented REST endpoints for custom UIs.

### Security

- `cbor2`, which the app uses directly to decode public keys, is declared with a patched floor
  (`>=5.9.0`) instead of arriving only through `webauthn`.
- Every login mode ships off. The RP ID and origins come from pinned configuration — a `host_name`
  origin within the RP ID scope plus explicitly listed Passkey Origins — never from request
  headers, and an RP ID never implies trust in `https://<rp_id>`.
- Passwordless sign-in and action confirmation require user verification; a credential first
  registered without it needs the password once before it can sign in alone.
- A repeated non-zero signature counter is always rejected; a regression flags the passkey and
  emails its owner, or is rejected when so configured. Counters are reclassified under row locks
  before any session or grant is minted.
- When the user is known before the ceremony, a returned `userHandle` must belong to that user
  (WebAuthn L3 §7.2), and the credential must be in that ceremony's allow-list.
- Enrolled second-factor users are held at the final login hook on every core login path, not
  only on the login page; the one-time-code fallback is a single-use, user-bound handoff.
- Passkey management, confirmation, password re-auth and `@passkey_protected` actions require a
  signed-in browser session; API-key (`token` or `Basic`) or OAuth bearer requests get
  `BrowserSessionRequired` (403) and never
  open a sudo window or obtain a grant. Token-authenticated API requests are not subject to passkey
  sign-in checks, as with Frappe's two-factor authentication.
- A refused registration, confirmation or password re-auth raises `CeremonyFailed` (401) and keeps
  the user signed in; guest sign-in failures share one uniform error type.
- An impersonated session cannot register a passkey.
- Passkey Settings and System Settings check each other's floors under row locks, so concurrent
  saves cannot together disable the two-factor backstop or every login path.
- Guest endpoints are rate-limited per IP and signed-in endpoints per user. Test-only helpers need a
  test runner, or a System Manager on a site with `developer_mode` and `allow_tests`.
- Native-core handover requires an explicit capability marker; module presence alone never silences
  the app.
- Private security reporting (see `SECURITY.md`).

[Unreleased]: https://github.com/Andrometiq/frappe-passkeys/compare/v16.0.11...develop
[15.0.11]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.11
[16.0.11]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.11
[15.0.10]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.10
[16.0.10]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.10
[15.0.9]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.9
[16.0.9]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.9
[15.0.8]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.8
[16.0.8]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.8
[15.0.7]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.7
[16.0.7]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.7
[15.0.6]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.6
[16.0.6]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.6
[15.0.5]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.5
[16.0.5]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.5
[15.0.4]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.4
[16.0.4]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.4
[15.0.3]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.3
[16.0.3]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.3
[15.0.2]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.2
[16.0.2]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.2
[15.0.1]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.1
[16.0.1]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.1
[15.0.0]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v15.0.0
[16.0.0]: https://github.com/Andrometiq/frappe-passkeys/releases/tag/v16.0.0
