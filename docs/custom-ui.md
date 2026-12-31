# Build your own passkey UI

This app ships a complete, ready-to-use passkey experience — a login-page button,
a `/passkeys` self-service page, and a "Passkeys" section on the User form. You do
**not** need any of this to build your own.

Four integration levels, from least to most work:

| You want to… | Use | Guide |
| --- | --- | --- |
| Put the sign-in button and the reminder on your own page | One `<script>` line | [One line for your own page](#one-line-for-your-own-page) |
| Ship fast, restyle the app's barebones cards | The shipped cards + your CSS | [Semantic markup contract](#semantic-markup-contract) below |
| Build your own markup but reuse the ceremony logic | The **headless JS API** (`frappe.passkeys.headless`) | This page |
| Integrate with no JS asset at all (mobile, SPA) | The **REST endpoints** directly | [`rest-api.md`](rest-api.md) |

The headless API is the same code the app's own portal card engine calls, so your
custom UI runs the exact, tested ceremony path the shipped UI does. It carries **no
markup and no styling** — you supply the DOM, it does the WebAuthn + server dance.

---

## One line for your own page

Desk and every website page that extends Frappe's own template already show the reminder. A page with
its own HTML (a single-page app, a `www` page with its own `<html>`, a static file on the same site)
needs one line:

```html
<script src="/assets/passkeys/js/passkey_embed.js" defer></script>
```

It asks the server what this visitor needs and loads only that:

| Visitor | What the page shows |
| --- | --- |
| Signed in, asked for a passkey, has none | The same request as Desk, with the skips left. Once they are used up it can't be closed. |
| Signed in, **Everyone else** set to Nudge | A small card that can be closed. |
| Signed in with a passkey, or **Everyone else** set to Off | Nothing, and nothing more is loaded. |
| Guest | A button wherever the page has a `<passkey-login>` element, if the browser and the site support passkeys. |

To offer the button, put the element in your sign-in form:

```html
<passkey-login label="Use passkey" redirect="/my-app"></passkey-login>
```

| Attribute | Meaning |
| --- | --- |
| `label` | The button's text. Default: Use passkey. |
| `redirect` | Where to go after the sign-in. Without it the page reloads. |
| `button-class` | Your own button's classes, instead of the plain style. |

- Who is asked, how often and what they can put off come from
  [Passkey Settings → Enrollment](configuration.md#enrollment). The page decides nothing.
- Set the CSS variable `--passkey-accent` to your colour for the main button.
- A single-page app can listen for `passkey:signed-in` (it bubbles) and call `preventDefault()` to
  move on without a reload. After a sign-in of its own without a page load it calls
  `frappe.passkeys_embed.check()`, which asks the server again.
- In a Vue template, tell the compiler that `passkey-login` is a custom element
  (`compilerOptions.isCustomElement`), or put the element in the page's HTML.
- If the app is not installed, passkeys are off or the server can't be reached, the page works as if
  the line weren't there. It is not a security boundary: sign-ins are refused on the server.

Where it can't work:

- **Another site.** A passkey belongs to one site ([RP ID](glossary.md)). Each site needs the app
  installed and its own passkeys, and the page must be served from that site's address.
- **Native mobile apps.** They have no page to put the line in and use the
  [native API](mobile-apps.md#native-apps-that-use-oauth-tokens).
- **People who sign in without a password** (one-time code, email link) can add a first passkey only
  within the **Re-authentication Window** after they sign in, 10 minutes by default. Later the request
  still shows, but adding asks for a password: they sign in again first.

---

## The public JavaScript surface

Everything below is published on the `frappe` global. The lifecycle API lives under
`frappe.passkeys.headless`; the two pure libraries under `frappe.passkeys_*` are the
building blocks it (and you, if you go lower-level) are built on.

| Global | What it is |
| --- | --- |
| `frappe.passkeys.headless` | The markup-free lifecycle API (below). |
| `frappe.passkeys.confirm(action, params)` | Re-auth ("passkey signing") — resolve a single-use grant for a sensitive action. |
| `frappe.passkeys.call(method, args)` | Call a `@passkey_protected` method, running the confirmation on demand. |
| `frappe.passkeys.manage` | The **Desk-only** card renderers (`renderCards`, `addPasskey`, …). Not needed for a custom UI. `openManagerDialog` is deprecated and goes in the next release that raises the middle number: link to `/passkeys`, or render `renderCards(container, { root: container })` in your own dialog. |
| `frappe.passkeys_embed` | On a page with `passkey_embed.js`: `check()` asks the server again what the page must show ([above](#one-line-for-your-own-page)). |
| `frappe.passkeys_common` | Pure helpers: `detectCapabilities`, base64url, the L3 JSON shim, `mapDomException`, `LOGIN_STATES`, `createConfirmEngine`, … |
| `frappe.passkeys_manage_common` | Pure helpers: `MANAGE_METHODS`, `credentialViewModel`, `providerFor`, the nudge/enforcement decisions. |

`frappe.ui.passkey.headless` / `.confirm` / `.call` are forward-compatible aliases
(the intended core namespace). Only the headless bundle sets `.headless`; the Desk confirm and
portal bundles set `.confirm` and `.call` once, when they load.

### `frappe.passkeys.headless`

| Method | Resolves | Notes |
| --- | --- | --- |
| `detectCapabilities()` | `{supported, conditionalMediation, uvpaa, hybrid, immediateGet}` | `null` fields mean *unknown* — never coerce to `false`. `immediateGet` is Chrome's immediate UI mode (`uiMode: "immediate"`). |
| `login(opts?)` | a structured result (below) | First-factor discoverable sign-in: begin → `get()` → verify. `opts.mediation` / `opts.signal` for autofill. |
| `beginLogin()` | `{enabled, modes, stateId, options}` | Lower-level: fetch fresh options (also the config channel). A refused `begin_login` resolves `enabled: false`; it rejects only on a transport failure. |
| `completeUvSetup(setupId, password)` | a structured login result | Finish `uv_setup_required` with the returned `setupId` and a password collected by your UI. |
| `verifyLogin(stateId, assertion)` | a structured result (below) | Lower-level: verify an assertion you ran yourself. |
| `register(opts?)` | `{name, label, signal}` | Add a passkey: begin (+ re-auth if needed) → `create()` → verify. `opts.label`, `opts.flow`. `opts.flow` is only passed to `begin_registration`: `register()` always runs a modal `create()`. For conditional create, call `begin_registration` with that flow yourself and pass `mediation: "conditional"`; outside a password sign-in's window it is refused, and a confirmation doesn't help. |
| `listCredentials()` | `{credentials, passkey_only_login, site_rp_id}` | The caller's own passkeys. Not sudo-gated. |
| `renameCredential(name, label)` | `{name, label}` | Display-only, no re-auth. |
| `removeCredential(name)` | `{deleted}` | **Sudo-gated** — runs the confirmation engine. |
| `setPasswordlessOnly(enabled)` | `{passkey_only_login}` | Turn password login off/on for the account. Passkey re-auth only. Rejects `confirmation_unavailable` without a confirmation engine, otherwise what `frappe.passkeys.call` rejects. |
| `confirm(action, params)` / `call(method, args)` | grant / result | Proxies to `frappe.passkeys.confirm` / `.call`. |

**Login result shape** — `login()` and `verifyLogin()` never reject on a server refusal or a
transport failure; they resolve one of:

```js
{ ok: true,  redirect }                                   // signed in — navigate to redirect (or reload)
{ ok: false, reason: "disabled" }                         // no first-factor mode / unconfigured / begin_login refused (429, 417, origin)
{ ok: false, reason: "gesture", code, message, statusState }   // the browser get() failed/was cancelled
{ ok: false, reason: "server", kind, message, setupId?, statusState } // typed server refusal
{ ok: false, reason: "network" }                          // transport failure
```

`code` is the fixed DOMException taxonomy (`user_cancelled`, `not_supported`, …),
`kind` the typed-error taxonomy (`ceremony_expired`, `unknown_credential`,
`uv_setup_required`, …). `statusState` maps to the shipped `LOGIN_STATES` copy if you
want to reuse it. **All failure copy is deliberately generic** — the server never
reveals whether an account or credential exists, and neither should your UI.

**Registration / management errors** — `register`, `listCredentials`, `renameCredential`,
`removeCredential` **reject** an `Error` whose `.code` is one of
`already_registered`, `user_cancelled`, `add_expired`, `add_failed`,
`not_supported`, `confirmation_unavailable`, `list_failed`, `rename_failed`. When the server
can't be reached, `listCredentials`, `renameCredential` and `register`'s own requests reject
`list_failed`, `rename_failed` or `add_failed`. Two paths reject the confirmation engine's codes
instead ([`call()`'s list](#action-confirmation-for-your-own-methods), `network` included):
`removeCredential`, which runs through `frappe.passkeys.call`, and the confirmation `register()`
runs when its sudo window is absent. `.message`
is a human-readable string (the server's own message when it sent one — e.g. the
last-passkey delete guard — surfaced verbatim).

`conditionalMediation` reads the browser's `getClientCapabilities().conditionalGet` key,
with `isConditionalMediationAvailable()` as a fallback when the key is absent.

### Loading the assets

Serve these from the app's public tree (order matters — each reads the one before):

```html
<script src="/assets/passkeys/js/passkey_common.bundle.js"></script>          <!-- always -->
<script src="/assets/passkeys/js/passkey_manage_common.bundle.js"></script>   <!-- for management -->
<script src="/assets/passkeys/js/passkey_headless.bundle.js"></script>        <!-- the API -->
```

Every library ships as a `*.bundle.js` file. Esbuild content-hashes each one at
`bench build`, so on a **Frappe-rendered** page you should register the **bare bundle
name** (no `/assets` prefix) — via `web_include_js` on a website page, or `app_include_js`
in your `hooks.py` on Desk — and Frappe's `bundled_asset()` rewrites it to the hashed,
cache-busted URL. The raw `/assets/passkeys/js/…bundle.js` paths above are the
un-hashed physical fallback for a hand-rolled page Frappe doesn't render; they load, but
the browser may cache them across a deploy, so prefer the bare-name registration when you can.

A **login-only** page needs just `passkey_common.bundle.js` + `passkey_headless.bundle.js`. On Desk
and on authenticated website pages with a passkey mode enabled, these are already loaded.
The portal shim also supplies `frappe.boot.passkeys` and runs the stock enrollment
interstitial or nudge, including on custom `www` pages. You do not need a second gate;
removing `passkey_portal.bundle.js` removes that enrollment UX, not the server's login checks.

On a custom authenticated `www` page that makes POSTs during startup, bridge CSRF before
those scripts run; core's generic token injection follows colocated JavaScript. Use an
uncached page controller:

```python
import frappe
from frappe.sessions import get_csrf_token

no_cache = 1

def get_context(context):
    if frappe.session.user == "Guest":
        frappe.local.flags.redirect_location = "/login"
        raise frappe.Redirect
    context.csrf_token = get_csrf_token()
```

In the template's `page_content` block, before scripts that make requests:

```html
<script>
  window.frappe = window.frappe || {};
  frappe.csrf_token = {{ csrf_token | tojson }};
</script>
```

---

## Example: a custom login page

Your own markup, your own styles. The only app dependency is the two scripts.

```html
<form id="signin">
  <label>Email <input id="email" autocomplete="username webauthn"></label>
  <label>Password <input id="password" type="password" autocomplete="current-password"></label>
  <button id="pw-signin">Sign in</button>
  <button type="button" id="passkey-signin">Sign in with a passkey</button>
  <p id="status" role="status" aria-live="polite"></p>
</form>

<script src="/assets/passkeys/js/passkey_common.bundle.js"></script>
<script src="/assets/passkeys/js/passkey_headless.bundle.js"></script>
<script>
  const pk = frappe.passkeys.headless;
  const status = document.getElementById("status");

  document.getElementById("passkey-signin").addEventListener("click", async () => {
    const caps = await pk.detectCapabilities();
    if (!caps.supported) { status.textContent = "This device can't use passkeys."; return; }

    status.textContent = "Waiting for your device…";
    const r = await pk.login();                 // begin → navigator.credentials.get() → verify
    if (r.ok) { window.location.assign(r.redirect || "/app"); return; }

    // One generic message per outcome — never leak whether an account exists.
    status.textContent =
      r.reason === "disabled"                  ? "Passkeys aren't available here." :
      r.reason === "network"                   ? "Couldn't reach the server — try again." :
      r.code === "not_supported"               ? "This device can't use passkeys." :
      r.kind === "unknown_credential"          ? "That passkey isn't recognised here — sign in another way." :
      /* cancelled / timed out / anything else */ "Couldn't sign in with a passkey — try another way.";
  });
</script>
```

**Autofill (conditional UI)** is opt-in. Give the username field
`autocomplete="username webauthn"` (above) and, on page load, run a *silent*
conditional ceremony you can cancel when the user starts typing a password:

```js
const ac = new AbortController();
pk.login({ mediation: "conditional", signal: ac.signal }).then((r) => {
  if (r.ok) window.location.assign(r.redirect || "/app");
  else if (r.kind === "uv_setup_required") {
    status.textContent = "Sign in with your password to finish passkey setup.";
    // Collect a password, then call pk.completeUvSetup(r.setupId, password).
    // Handle its structured result before navigating; no session exists yet.
  }
});
// call ac.abort() before starting any explicit passkey/password flow
```

Handle `uv_setup_required` in the explicit button flow too. For a replacement password
form on a second-factor site, use `login_with_password` → `verify_second_factor`, or the
offered OTP flow; see [the REST contract](rest-api.md#guest--passkey-as-a-second-factor).

---

## Example: a custom "manage passkeys" page

```html
<ul id="cards"></ul>
<button id="add">Add a passkey</button>
<label><input type="checkbox" id="passwordless"> Passkey-only sign-in</label>
<p id="msg" role="status" aria-live="polite"></p>

<script src="/assets/passkeys/js/passkey_common.bundle.js"></script>
<script src="/assets/passkeys/js/passkey_manage_common.bundle.js"></script>
<script src="/assets/passkeys/js/passkey_headless.bundle.js"></script>
<script>
  const pk = frappe.passkeys.headless;
  const M  = frappe.passkeys_manage_common;   // optional: card view-models + copy
  const cards = document.getElementById("cards");
  const msg = document.getElementById("msg");

  async function render() {
    const { credentials, passkey_only_login } = await pk.listCredentials();
    document.getElementById("passwordless").checked = !!passkey_only_login;
    cards.innerHTML = "";
    for (const cred of credentials) {
      const vm = M.credentialViewModel(cred);          // label, provider, backup badge, dates
      const li = document.createElement("li");
      li.textContent = vm.label + (vm.badge ? " · " + vm.badge.key : "");
      // …your own Rename / Remove buttons, wired to the calls below…
      cards.appendChild(li);
    }
  }

  document.getElementById("add").addEventListener("click", async () => {
    try { await pk.register(); msg.textContent = "Passkey added."; render(); }
    catch (e) {
      if (e.code === "user_cancelled") return;
      msg.textContent = e.code === "already_registered"
        ? "This device already has a passkey for this account." : e.message;
    }
  });

  async function rename(name, label) { await pk.renameCredential(name, label); render(); }

  async function remove(name) {
    try { await pk.removeCredential(name); msg.textContent = "Passkey removed."; render(); }
    catch (e) { if (e.code !== "user_cancelled") msg.textContent = e.message; } // e.g. the last-passkey guard
  }

  document.getElementById("passwordless").addEventListener("change", async (ev) => {
    try { await pk.setPasswordlessOnly(ev.target.checked); render(); }
    catch (e) { ev.target.checked = !ev.target.checked; msg.textContent = e.message; }
  });

  render();
</script>
```

`listCredentials()` returns all the caller's rows, including disabled ones; the raw fields
are listed in [the REST reference](rest-api.md#passkeysapicredentialslist_credentials).
`credentialViewModel(cred)` returns `name`, `label`, `providerName` (null if unknown),
`hasProvider`, `unknownProviderKey`, `badge` (`{synced, key, hintKey}`: "Synced" when the passkey is
backed up, "Saved on one device only" when it is not backup-eligible, `null` otherwise; rows you fetch yourself
need `backup_state` and `backup_eligible` for it), `enabled`, `rpId`, `stale`,
`usable`, `flagged`,
`flaggedReason`, `discoverable`, `created`, `lastUsed`, and `a11y: {rename, del}`.

Turning on **Passkey-only sign-in** needs at least two usable passkeys and an active
passkey login mode. Use those checks to explain a disabled switch; the server enforces both.
Removal is limited to 10 requests/hour/user. Its 429, like an action validation refusal,
currently rejects with `confirmation_failed`; show the error message without retrying in a loop.

### Removing a passkey needs a confirmation engine

Removing a passkey is sudo-gated. Turning passkey-only sign-in on or off needs a
passkey grant, never a password or a sudo window. Either call may return
`HTTP 401 PasskeyConfirmationRequired`. Both route
through `frappe.passkeys.call`, which runs that confirmation and retries. On Desk and
on the app's portal pages `frappe.passkeys.call` is already wired. On a **bare** page
you wire it once from the pure engine and your own tiny modal. `register()` also uses
this engine when its sudo window is absent; without it, registration rejects
`confirmation_unavailable`. Its re-auth UI runs inside the `register()` promise.

The guarded assignments below retain any installed engine. On an authenticated `www`
page the portal bundle normally installs one first, so these keep its stock modal.
To use your own modal, assign both methods without `||` after the portal bundle loads, and also
set `frappe.ui.passkey.confirm = frappe.passkeys.confirm; frappe.ui.passkey.call = frappe.passkeys.call;`
so the aliases follow:

```js
const C = frappe.passkeys_common;
const engine = C.createConfirmEngine({
  post: (method, body, headers) => fetch("/api/method/" + method, {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Frappe-CSRF-Token": frappe.csrf_token, ...headers },
    body: JSON.stringify(body || {}),
  }).then((r) => r.json().then((body) => ({ ok: r.ok, status: r.status, body }))),
  runGesture: (opts, { signal } = {}) => navigator.credentials
    .get({ publicKey: C.parseRequestOptionsFromJSON(opts), signal })
    .then((cred) => C.authAssertionToJSON(cred)),
  ui: makeYourConfirmModal,   // your DOM; see the controller contract below
  promptWithDialog: true,     // optional: open the passkey prompt with the dialog (below)
  onServerMessages: showYourMessages, // optional: a successful call's server messages (below)
});
frappe.passkeys = frappe.passkeys || {};
frappe.passkeys.confirm = frappe.passkeys.confirm || engine.confirm;
frappe.passkeys.call = frappe.passkeys.call || engine.call;
```

`ui` is a controller object, or a function returning a fresh one per confirmation. The
engine calls a supplied factory once per ceremony; clean up listeners in `done` when reusing DOM.
Implement the six required methods; `promptClosed` is optional:

| Method | Called when |
|---|---|
| `chooseMethod({action, actionLabel, parameterSummary, canPasskey, canPassword, cancel})` | A passkey is available (password may also be available). Resolve `"passkey"` or `"password"`; reject to cancel, with an error whose `.code` is `user_cancelled` (the engine passes your rejection through unchanged; for example `new frappe.passkeys_common.ConfirmError("user_cancelled", message)`). Call `cancel()` when the user closes your dialog, before or after the pick (below). With `promptWithDialog`, it may stay unsettled: the automatic prompt can finish first. |
| `collectPassword({action, actionLabel, parameterSummary, cancel, usePasskey})` | The password leg starts, and again after each refused password. Resolve the password; reject to cancel (with `.code` `user_cancelled`, as above). Call `cancel()` when the user closes your dialog, also while the password is checked (below). `usePasskey` is there while a passkey can still be used: call it once when the user picks their passkey instead (for example a **Use a passkey instead** button), and leave this promise unsettled; the engine opens the passkey prompt. |
| `passwordError(message)` | The server refused the password step and the engine is about to call `collectPassword` again: a wrong password, the 5-failure lockout, an action that needs a passkey, password re-authentication turned off for a passkey holder, or a 429. Show `message`, the server's reason, on the retry prompt; don't replace it with your own "wrong password" text. On a 429 `message` is the engine's own "Too many attempts. Wait a moment, then try again."; after the fifth refused password in one confirmation the engine rejects `confirmation_failed` without asking again. |
| `announce(message)` | Status for screen readers (for example "Waiting for your passkey…"). |
| `busy(isBusy)` | A passkey is being verified, or a prompt the user picked is open. |
| `done(isOk)` | The confirmation finished or failed. Close your modal here. With `promptWithDialog`, it may come, with `true` or `false`, while `chooseMethod` is still pending; so may `done(false)` after `cancel()`, with `chooseMethod` or `collectPassword` still pending. |
| `promptClosed({action, actionLabel, parameterSummary, canPasskey, canPassword, cancel})` (optional) | The passkey prompt closed, or the browser refused it, without a passkey, and your dialog's choices stay. Say so and how to try again, in your own buttons' words. Implementing it also turns on the return to the choice (below). |

With only password available, the engine goes straight to `collectPassword`, whose argument
carries the same `cancel()`.

Call `cancel()` whenever the user closes your dialog (Esc, a close button, a route change), also
after the pick or while a password is checked. The engine then calls `done(false)`, rejects with
`user_cancelled` at once and aborts the passkey prompt's `signal`. It sends nothing more: an
assertion or password that arrives later is never sent, and the answer to a verify or password
check already sent is dropped, so its grant is never used. For `passkeys.manage`, a verify or
password check already sent still opens the manage-passkeys window on the server: the user did
confirm. After `done`, `cancel()` does nothing. A controller that never calls it works as before:
rejecting `chooseMethod` or `collectPassword` (with `.code` `user_cancelled`) cancels while it is pending, but a close after the
pick or while a password is checked does not stop the confirmation.

Without `promptWithDialog` (the default), the engine opens the passkey prompt only after
`chooseMethod` resolves `"passkey"`: it calls `busy(true)` and `announce`, then `runGesture`, and
`done` comes after `chooseMethod` has settled, unless you call `cancel()` first.

**Back to the choice.** When your controller has `promptClosed`, a prompt the user picked (with
**Confirm with passkey**, or with `usePasskey`) that closes without a passkey doesn't end the
confirmation. The engine calls `busy(false)`, then `chooseMethod` again on the same ceremony, then
`promptClosed`; it never opens the prompt by itself then, because the click that opened the last one
may still count as user activation. So `chooseMethod` can run more than once in one confirmation:
show the choices again in the same dialog, and resolve it only from the user's next pick, never on
its own, or the prompt reopens in a loop. A closed dialog (`cancel()`) or a refused verify still
ends it. Without `promptClosed`, a closed prompt rejects `user_cancelled`, as in earlier releases.

With `promptWithDialog: true` (the desk and portal dialogs set it), the engine opens the prompt
itself, so the user confirms without a click while your dialog shows what is being confirmed:

1. The engine calls `chooseMethod`, then waits one frame (a frame callback, then a task). It does
   not watch your DOM: have your dialog on screen, with no fade or slide-in, before `chooseMethod`
   returns.
2. It then calls `runGesture(options, { signal })`, but only if `chooseMethod` has not settled
   and the user clicked or pressed a key on the page in the last few seconds
   (`navigator.userActivation.isActive`; without that API it waits for the dialog's button). The
   check is page-wide: it does not show that this confirmation came from that input, so one your
   script starts from a timer, a route change or a realtime event soon after the user clicked or
   typed also gets the automatic prompt. One started with no recent input, such as on page load,
   waits for the user's pick, as without the option. The prompt itself still needs the user's
   touch, PIN or biometric.
3. If the prompt succeeds, the engine verifies and calls `done(true)`, or `done(false)` if the
   verify fails; your `chooseMethod` promise is left unsettled.
4. If the browser refuses the prompt or the user closes it, the engine calls `promptClosed` if your
   controller has it, and waits for `chooseMethod`: `"passkey"` then runs a fresh gesture on the
   same ceremony, `"password"` the password leg. A `"passkey"` pick while the prompt is still open
   uses that prompt and calls `busy(true)` and `announce` under it. Until the prompt finishes or the
   user picks passkey, the engine calls neither `busy` nor `announce`.
5. `signal` is aborted when `chooseMethod` resolves `"password"` while the prompt is open, or
   rejects, or when you call `cancel()` (the user closed the dialog). After a password pick that
   closed an open prompt, `collectPassword` gets no `usePasskey`. Pass `signal` to
   `navigator.credentials.get` so the prompt closes with your dialog; an assertion that arrives after
   that is never verified. After a `"passkey"` pick, only `cancel()` stops the prompt.

Every gesture gets `{ signal }`: the prompt the engine opens by itself, and the one the user's
`"passkey"` pick starts, with or without the option. Pass it to `navigator.credentials.get`, as in
the example, so `cancel()` closes the prompt too. Earlier releases passed `options` only to a
picked gesture; the example's default, `(opts, { signal } = {})`, works with both.

A method can succeed and still send messages with `frappe.msgprint`, such as the warning that
some of a removed passkey's sessions may still be signed in. `call()` resolves the method's result
either way. To show the messages, pass `onServerMessages(messages)`: the engine calls it before
`call()` resolves, with one `{message, indicator, title}` object per message, as `frappe.msgprint`
takes them. `message` is HTML written by the server, as `frappe.msgprint` renders it. Messages of
errors the server caught and recovered from (such as a notification email that failed) are left
out. If `onServerMessages` throws, the error is logged and `call()` still resolves. Without
`onServerMessages` the engine shows nothing. The Desk engine hands them to `frappe.msgprint`; the
portal engine shows them in its own dialog.

`passkey_portal.bundle.js` is a full, self-contained reference implementation of
`makeYourConfirmModal` (a `role="dialog"` overlay with focus trap and Esc handling).

### Action confirmation for your own methods

The same engine gates any of *your* whitelisted methods. The optional `display_label` and
`display_params` decorator arguments provide translated, human-readable confirmation context:

```python
@frappe.whitelist(methods=["POST"])
@passkey_protected(
    action="myapp.release_payment",
    bind_params=["payment_id", "amount"],
    display_label="Release payment",
    display_params={"payment_id": "Payment", "amount": "Amount"},
)
def release_payment(payment_id, amount):
    ...
```

Only the arguments named in `bind_params` are bound to the grant: a named parameter binds its value
(defaults applied), naming the `*args` / `**kwargs` parameter binds the whole tuple / mapping, and any
other name binds that `**kwargs` key only when the call passes it. A bound parameter hinted `bytes`,
`set` or an `Enum` is not supported. A bound `Decimal` that is not whole needs a value a float prints
exactly (any value of up to 15 significant digits); hint the parameter `str` for more digits. A
protected action requires a
passkey by default; set `allow_password_fallback=True` to also let a user confirm with their password.
`allow_sudo_window` defaults to false; set it true to let a live management sudo window satisfy the
gate with no new gesture.

`action` is at most 140 characters, `display_params` must be a subset of `bind_params`, and every
`bind_params` name must be a parameter of the method (or reach its `**kwargs`) — decoration raises
`ValueError` otherwise. A call that does not bind to the signature (missing or unexpected
arguments), or whose bound name also arrives as a `**kwargs` key, is refused with
`PasskeyConfirmationRequired` and no payload fingerprint, before any grant is consumed. Undeclared
arguments are never returned to the client. The server emits `action_label` and `parameter_summary`,
translating labels and rendering booleans/nulls as safe display values. The 401's top-level
`parameter_summary` is an array of `{label, value}` rows (for example
`[{label: "Amount", value: "250"}]`), passed to the controller as `parameterSummary`; render it as
text, never HTML. These fields are presentation only: the grant remains bound to the canonical
server-side payload fingerprint. Call the method with:

```js
await frappe.passkeys.call("myapp.api.release_payment", { payment_id, amount });
// or resolve a grant yourself:
const grant = await frappe.passkeys.confirm("myapp.release_payment", { payment_id, amount });
```

With `confirm()`, send each bound value in its JSON form: a number for a numeric parameter, and a
date, datetime or time as Frappe's text (`"2026-12-01 10:30:00"`); see
[the REST reference](rest-api.md#passkeysconfirmbegin_confirmation). `call()` needs nothing: it
echoes the server's fingerprint.

Prefer `call()` for decorated third-party methods. Its initial 401 publishes the action policy to
site-scoped Redis, so the confirmation and password-fallback requests behave identically if they
land on another worker. A direct `confirm()` is appropriate when the action policy is eagerly loaded
on every worker; an unknown action deliberately fails closed without a password fallback.

`call()` can reject with `user_cancelled`, `not_supported`, `no_credentials`,
`confirmation_failed`, `fallback_unavailable`, or `network` (the confirmation engine's
codes). `fallback_unavailable` means neither a passkey nor password confirmation is
available. `confirmation_failed` also covers a protected method's refusal after successful
confirmation and a server's refusal to start one that carries a message (for example an
impersonated session); show `.message`. A start refused without a message rejects `network`: a
rate-limited begin (30 / 300 s), a site with no working RP ID, a page origin that isn't
configured, or a signed-out session. Expired confirmations say "That took too long — please try again."

When the method succeeds, `call()` shows the messages it sent with `frappe.msgprint`: on Desk as
`frappe.call` does, on the app's portal pages in a dialog. A custom engine shows them only through
`onServerMessages` (above).

On Desk, a route change closes any open dialog, so a confirmation that is open when Desk routes
rejects with `user_cancelled`. Start confirmations from a user action on a page that has finished
loading, not while Desk is still routing its first page.

For server tests, follow the enrollment, request, confirmation and grant helpers in
[`test_confirm_api.py`](../passkeys/tests/test_confirm_api.py), using
[`SoftAuthenticator`](../passkeys/tests/soft_authenticator.py) to produce a UV assertion
for `begin_confirmation` → `verify_confirmation`. Present the returned grant in the
`X-Passkey-Grant` request header in the same browser-session fixture before calling your
decorated method. Test refusal without a grant and after reuse; these helpers run real
verification and are test fixtures, not a production bypass.

---

## Semantic markup contract

If you would rather **embed the app's barebones cards and only restyle them**, every
element the renderers emit carries a stable, semantic class hook and no opinionated
styling beyond what already ships (all colours are Frappe CSS variables). Style these;
do not depend on the DOM *nesting* staying identical.

**Cards** (`renderCards` / the portal `/passkeys` list; `.passkey-cards-root` is set on Desk's
`renderCards` and the User form only, not on the portal list):

| Hook | Element |
| --- | --- |
| `.passkey-cards-root`, `.passkey-card-list` | list container / `<ul role="list">` |
| `.passkey-card`, `.passkey-card-disabled` | a credential row (disabled variant) |
| `.passkey-card-stale`, `.passkey-stale-note` | stale row and its “Made for …” note; can coexist with Disabled or Flagged |
| `.passkey-card-glyph` | leading icon slot |
| `.passkey-card-label`, `.passkey-card-labelrow` | the credential name |
| `.indicator-pill` (`green` / `blue` / `gray`) | Synced / Saved on one device only / Disabled pills; the label is the pill's text |
| `.passkey-card-meta`, `.passkey-card-provider`, `.passkey-card-created`, `.passkey-card-lastused` | provider + dates; `.passkey-card-provider` is omitted when the provider is unknown |
| `.alert.alert-danger` | the security-flagged notice (`role="alert"`) |
| `.passkey-card-actions`, `.passkey-icon-btn` | the Rename / Remove buttons |
| `.passkey-card-add-row`, `.passkey-btn` | the "Add a passkey" row |
| `.no-result` | the zero-passkeys empty state (centered muted text plus the add button) |
| `.passkey-only-row`, `.passkey-only-label`, `.passkey-only-help`, `.passkey-only-toggle` | the passwordless switch |
| `.passkey-impersonated`, `.passkey-impersonated-notice` | the read-only cards an impersonated session sees (no add, rename, remove or switch) |

Use `list_credentials`' server `stale` and `usable` booleans and `site_rp_id`. A disabled
current-RP credential is not stale; a blank stored RP is stale. Only usable keys count toward
the passkey-only switch's two-key enable threshold. The management view model exposes `rpId`,
`stale` and `usable`; admin inventory fallback needs `siteRpId` from boot.

`staleNotice(payload)` returns `staleNudgeBody` when stale keys exist but none are usable, or
`siteOffNotice` when `site_rp_id` is null. The shipped prompt uses `.alert.alert-info`; Add is
hidden while the site is off. Stale removal still needs ownership and management sudo.

For Signals use the response's `rp_id`, never `location.hostname`; null or missing signal data
means no call, while a valid payload with an empty ID list still signals that list. Map
`CredentialNotForThisSite` to `credential_not_for_site` (a failed confirmation in the confirmation
UI), never `unknown_credential` or `signalUnknownCredential`.

**Login button + status** (`passkey_login.bundle.js`): `.btn-passkey-login`,
`.passkey-glyph`, `.passkey-label`, and the status line `.passkey-status`
(`--progress` / `--success` / `--neutral` / `--error` tone modifiers, `__icon` / `__text` parts).

**Nudge banner**: `#passkey-portal-nudge` (`alert alert-info`).

For your own enrollment UI, call `frappe.passkeys_manage_common.enforcementDecision(
frappe.boot.passkeys, caps)` with `caps` from `detectCapabilities()`. It returns
`{show, blocking, variant, notifyAdmin, graceRemaining, reason}`. `show` alone does not
mean blocking: `variant: "nudge"` is non-blocking; `variant: "enforce"` uses `blocking`
to distinguish the required gate from grace. `notifyAdmin` requests an `incapable` report
through `record_enforcement`; the server validates it.

`frappe.boot.passkeys.impersonated` is `true` while the session impersonates the user through
core's Impersonate (the Administrator, or on v16 any role granted the User `impersonate` permission).
`enforcementDecision`, `nudgeDecision` and `upsellDecision` then never prompt
(`reason: "impersonated"`), and a custom UI should hide its add, rename, remove and
passwordless controls (`frappe.passkeys_manage_common.isImpersonated(boot)`). The server refuses
every passkey change and confirmation from such a session with `ImpersonatedSessionRefused` (403)
regardless; `mapServerExcType` maps it to `impersonated_session`, and the server's message says why.

**The visually-hidden live region** (`.passkey-sr-only`) backs every announcement outside a
dialog — never `display:none` it; screen-reader users depend on it. A dialog's errors are spoken
by its own `role="alert"` line only, and a Desk toast (`frappe.show_alert`, itself a live region)
by the toast only, so each is heard once.

---

## Security invariants an integrator must not break

WebAuthn's security comes from the browser binding each assertion to the exact origin
that requested it. A custom UI keeps that intact by holding these lines:

1. **Serve over HTTPS.** WebAuthn only runs in a secure context (`localhost` is the
   one dev exception). Plain `http://` on any real host silently disables everything.
2. **Run the ceremony on the RP's own origin — never proxy or iframe it
   cross-origin.** `begin` → `navigator.credentials.get/create` → `verify` must all
   happen on an origin that matches the site's configured **RP ID / allowed origins**
   (see [`configuration.md`](configuration.md)). Relaying a ceremony through another
   origin either fails closed or *is* the phishing attack the technology exists to
   stop.
3. **Never cache, store, or replay a challenge.** `begin_*` responses are single-use
   and short-lived; the server consumes each one atomically. A challenge is spent once an
   assertion is posted: never re-POST one, and fetch fresh options after any verify. A prompt
   that returned no assertion may be reopened on the same options while they are live.
4. **Keep requests same-origin and CSRF-safe.** Send `credentials: "same-origin"` and
   attach `X-Frappe-CSRF-Token: frappe.csrf_token` on authenticated POSTs (the
   headless transport does both for you). Guest login endpoints are CSRF-exempt but
   protected by an `HttpOnly` binder cookie the server sets and checks — so run the
   whole guest ceremony in the **same browser context**, first party.
5. **Don't invent existence signals.** Surface the generic failure copy; the server
   deliberately returns uniform errors so an attacker can't enumerate accounts or
   credentials. Do not branch your visible copy on anything that could reveal one.
6. **Let the server be the authority.** Client checks (capability, credential counts,
   and the like) are for UX only; every rule is enforced server-side. Trust its
   verdict, don't reimplement it.

---

## See also

- [`rest-api.md`](rest-api.md) — the raw endpoints, for a mobile app or a no-JS SPA.
- [`mobile-apps.md`](mobile-apps.md) — let a native iOS/Android app share the site's
  passkeys (Trusted App Origins + the two well-known files).
- [`configuration.md`](configuration.md) — the RP ID / origins your UI must serve from.
- [`security.md`](security.md) — the full security model.
