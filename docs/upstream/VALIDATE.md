# Upstream adoption validation checklist

This checklist defines evidence required before claiming that a core patch is compatible with the
app or that an installed app can yield to core. It is not evidence that the checks currently pass.

## 1. Pin and map

- [ ] Record the app commit, core commit, Frappe version, Python, Node, database, browser, and date.
- [ ] Re-read the target core auth, two-factor, settings, routing, session, and login UI code.
- [ ] Replace every proposal in this directory with a rebased diff; do not apply old line-number patches.
- [ ] Inventory all app hooks, endpoints, routes, DocTypes, defaults, cache keys, assets, and lifecycle
      hooks from the actual tree.
- [ ] Resolve schema, module ownership, API names, and backport policy with maintainers.

## 2. Prerequisite seams

Each [work package](README.md#proposed-work-packages) that lands as its own core change carries
these checks, on top of the gates below.

- **Two-factor provider seam**
  - [ ] Issuance and verification are located at the target ref, LDAP and imported aliases
        included. A typed provider interface (can this user use it; issue one short-lived
        challenge; consume and verify it before login completes) has a deterministic
        duplicate-provider policy.
  - [ ] Stock OTP paths stay unchanged where practical, and every behaviour delta is documented.
  - [ ] A verification request cannot re-issue or reuse a challenge.
  - [ ] Client dispatch trusts no provider-controlled HTML or message text.
  - [ ] Tests cover a provider that is absent, configured, unconfigured for this user, replayed,
        expired, and verified concurrently.
- **Password-disable validator**
  - [ ] Every login path `disable_user_pass_login` affects is identified at the target ref, and
        passkey login is shown to survive that gate.
  - [ ] The native passkey field lands with the validator, or in a sequence that guarantees the
        schema exists first; a truthy database value alone never counts as a working method.
  - [ ] Site-wide password disable keeps no implicit Administrator exemption, so recovery needs a
        tested passkey or console path.
  - [ ] Per-user credential floors and passkey-mode settings locks stay; the site-wide predicate
        does not replace them.
  - [ ] Tests cover each surviving method alone, in combination, all off, migration, and rollback.
- **Native login surface**
  - [ ] The login bundle loads only on the login page, and only while a passkey mode is on; without
        WebAuthn the page still works.
  - [ ] Enablement and config reach the page from the server without revealing whether an account
        exists. The app renders `{enabled, modes}` into the page (`frappe.boot.passkeys_login`); a
        native page carries them in its render too, so the second-factor prompt never waits on a
        guest call.
  - [ ] Conditional mediation is armed at the current documented lifecycle point, and begin, get
        and verify stay in one first-party context so the binder cookie and exact origin hold.
  - [ ] The native endpoint names and typed errors are final; no app endpoint alias survives by
        accident.
  - [ ] The prompt timing carries over: immediate UI mode on the button's first click, the
        second-factor prompt opening by itself (with the autofill request aborted first), a
        ceremony prepared after each failed attempt, and a dialog that cannot be closed while its
        verify is pending.
  - [ ] Tests cover password reset, email-link, social and LDAP sign-in, OTP, translations,
        keyboard and screen-reader use, conditional UI, the explicit button, cancellation, retry,
        and the session redirect.
- **Conditional UI token**
  - [ ] Every active login markup puts `autocomplete="username webauthn"` on the real username
        field, keeps its autofill and accessibility, and stays harmless in browsers without
        conditional mediation. The token alone is not native passkey support.
- **Settings placement**
  - [ ] Fold into System Settings, keep a linked single, or a hybrid of the two, chosen with core
        maintainers; one owner per stored value, never one setting split across two singles.
  - [ ] Wherever the fields land, the app's validate chain (passkey-only guard, mode floor, RP ID
        and origin checks, numeric bounds, mobile association checks, second-factor floor) and its
        whitelisted endpoints (five reads and the stale removal) come with them, and the settings
        client script and posture surfaces follow.
- **Enrollment-scoped email links**
  - [ ] The current `login_via_key` flow, its rate limits and its host-header hardening
        (CVE-2026-47194) are confirmed at the target ref.
  - [ ] Link minting and session creation take a purpose scope. The default stays a full login
        link, and generated URLs use the pinned origin set, never request headers.
  - [ ] The scope is enforced server-side on every request in the scoped session and fails closed;
        setup reuses the existing enrollment surfaces.
  - [ ] Tests show a scoped link reaches no non-enrollment endpoint, that expiry, single use and
        rate limits match login links, and that generated URLs carry only a pinned origin.

## 3. Existing-core regression gates

- [ ] Existing password, email-link, OAuth/social, LDAP, OTP App, SMS, and Email login suites pass
      with no passkey provider configured.
- [ ] Provider resolution fails closed on malformed, duplicate, missing, or throwing providers.
- [ ] Existing login envelopes, password reset, account disable, login tracking, impersonation,
      session hooks, CSRF, and rate limits remain intact.
- [ ] The password-disable validator refuses a no-surviving-method configuration and accepts native
      passkey login only when the corresponding native feature is actually available.
- [ ] Login markup and conditional UI are covered by server assertions plus a real browser smoke test;
      browser retry settings do not conceal assertion-level failures.

## 4. Passkey security contracts

- [ ] No username/credential enumeration is introduced at first-factor begin.
- [ ] Exact origins resolve only from compatible `host_name` plus explicit origins; empty is invalid;
      RP ID does not synthesize `https://<rp_id>`; iOS exact-origin behavior is tested.
- [ ] Binder, challenge, confirmation grant and OTP fallback marker claims are atomic and single-use
      across workers; grace defers are recorded once per session under the User lock, across workers
      and cache restarts.
- [ ] Passwordless and confirmation UV rules are enforced from authenticator data.
- [ ] Sign-count replay/regression and backup-flag policies preserve upward-only state under races.
- [ ] Password+passkey ceremonies reject password rotation through a keyed non-reversible version.
- [ ] Enrolled second-factor users are vetoed on password, email-link, social/OAuth, LDAP, direct OTP,
      and other core completion paths unless native passkey or the one-time fallback marker succeeded.
- [ ] Administrator is exempt only from passkey-only sign-in; an enrolled second-factor Administrator
      is covered by the same veto.
- [ ] Registration, credential/UV writes, credential floor, and settings transitions are tested with
      real concurrent transactions.
- [ ] `display_params` cannot expose unbound arguments and display metadata cannot weaken grant binding.

## 5. Data migration and recovery

- [ ] Exercise an app-installed site containing multiple users/credentials, counters, backup/UV state,
      flags, non-default settings, role child rows, and nudge/grace state.
- [ ] Verify row counts and field-by-field values before/after migration without relying on matching
      DocType names.
- [ ] Verify child rows are re-parented/transformed with no orphans or duplicates.
- [ ] Re-run the adoption patch to prove idempotency.
- [ ] Test backup restore, rollback to app authority, and recovery from a failed mid-upgrade migration.
- [ ] Verify export v2 HMAC/site binding, `0600` atomic output, empty-table default import, rejection
      reporting (rows bound to another account under an exported user name included), and an
      explicitly reviewed `allow_existing=True` merge.

## 6. Native association and browser surfaces

- [ ] Android accepts only exact SHA-256 signing-certificate fingerprints and uses the delivered app-
      signing certificate.
- [ ] iOS `https://<rp_id>` is present in the exact origin allowlist when asserted.
- [ ] Both association files return bare JSON, `200`, no redirect, correct content type, and
      `Cache-Control: public, max-age=3600` and no `Set-Cookie`; incomplete settings return `404`.
- [ ] Web, iOS, and Android cross-surface registration/assertion are tested on target devices.
- [ ] Login, management, confirmation, enrollment, accessibility, translations, and no-WebAuthn
      degradation are tested in supported browsers.

## 7. Handover and coexistence

- [ ] With `frappe.passkey` present but no marker, a fresh install is refused and an already-installed
      app remains active.
- [ ] Core defines `FRAPPE_PASSKEYS_APP_HANDOVER = "frappe-passkeys-app-handover-v1"` only in the
      validated implementation.
- [ ] With the marker present, every app hook is inert and every app endpoint follows the documented
      `417 PasskeyServedByCore` contract; enumerate dynamically rather than pinning a count here.
- [ ] Prove there is one login veto, one credential writer, one sudo/grant authority, one route/UI,
      one association-file owner, and one session-minting path.
- [ ] Uninstall the dormant app, then verify native login, recovery, and credentials again.

## 8. Release claim

- [ ] All required core CI and security/static-analysis gates pass at the recorded commit.
- [ ] The exact app-to-core upgrade is validated on a production-like staging topology.
- [ ] Changelog, migration, rollback, recovery, and security-reporting docs are reviewed.
- [ ] The claim states the tested refs and scope. A moving branch-tip pass is never described as a
      release gate or global compatibility proof.
