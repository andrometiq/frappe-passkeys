# Agent Guide

This repo is a Frappe **app** that adds WebAuthn / passkey authentication to a Frappe site:
passwordless login, passkey-as-second-factor, and an `@passkey_protected` action-confirmation
primitive other apps can build on. It is built to be **mergeable into Frappe core** — one
feature-detecting codebase across `version-15`, `version-16`, and `develop`, no monkeypatching,
all enforcement server-side. Prefer small, direct changes that keep the endpoints, hooks, and
client bundles thin and put real behavior in the domain modules.

Read `CONTRIBUTING.md` before starting — it owns the human process (dev setup, branch model,
commit style, the exact test commands, releases). This guide owns the code map and the taste.

## Main Rules

- Put real behavior in the domain modules (`engine`, `ceremony`, `policy`, `state`, `posture`,
  `confirm`, `session`, `install`, `errors`) and the DocType controllers. Keep the whitelisted
  endpoints (`passkey.py`, `api/`), the Frappe hooks (`hooks.py`), and the client bundles (`public/js/*.bundle.js`) thin:
  parse, authorize, then delegate.
- **Hook-path import discipline is mandatory.** Any module reachable from an every-request hook
  chain — `on_login`, `on_session_creation`, `on_logout`, `after_request`, `extend_bootinfo`,
  `update_website_context`, `doc_events`, install/migrate — must NOT import `webauthn` (directly or
  transitively). In the serving process, `webauthn` is imported lazily inside ceremony endpoint
  bodies only, so a broken crypto wheel can never take down login or boot. The only top-level
  `import webauthn` lives in
  `engine.py`. Mode-enable validation probes the engine in a separate bounded process; it must not
  import crypto into the serving worker. `.github/helper/import_gate.sh` enforces module-import
  isolation in CI — keep it green.
- All enforcement is **server-side**. The client may gate UI on site policy, but the real boundary
  is a whitelisted server check (`frappe.only_for(...)`, ownership ladders, veto hooks). Never
  trust a client-supplied identity or capability flag.
- **Fail closed.** A consumed, expired, evicted, or unverifiable ceremony/grant returns a uniform
  typed error, never a silent pass. Do not add a skip-verification path.
- Every behavior change ships with a test in the same change (server-side: a test that only proves
  the client gate is not enough), and the relevant `docs/*.md` (and `CHANGELOG.md` for auth /
  migration / origin / lifecycle changes) is updated with it.
- Do not commit generated assets (`passkeys/public/dist/` is gitignored; CI rebuilds it) or
  scratch/plan markdown.

## Useful Entry Points

- `passkeys/hooks.py`: the Frappe app manifest — every seam into core (asset bundles, `doctype_js`,
  install/uninstall/migrate, website-context shims, boot, session lifecycle, `after_request`,
  `doc_events`). Start here to see how the app attaches to Frappe.
- `passkeys/passkey.py`: guest-facing first-factor passwordless login (`begin_login` /
  `verify_login`), the password+passkey second-factor flow (`login_with_password` /
  `verify_second_factor` / `fallback_to_otp`), the uv-setup step-up, the guest translations
  endpoint, and the User cascade.
- `passkeys/errors.py`: the typed-error wire contract (exception classes + HTTP statuses) and the
  dormancy guard `refuse_if_core_native`.
- `passkeys/ceremony.py`: shared ceremony primitives used by every ceremony endpoint (request
  host/origin checks, credential resolve-and-lock, sign-count advance). `webauthn`-free.
- `passkeys/api/registration.py`: authenticated, sudo-gated registration ceremony endpoints.
- `passkeys/api/native.py`: the non-whitelisted Python API another app uses to verify a
  passwordless passkey sign-in and issue its own tokens (`begin_authentication` /
  `verify_authentication`); off unless Passkey Settings allows native apps.
- `passkeys/api/setup_link.py`: one-time links that add a passkey for a user who lost theirs; behind a
  System Manager's own passkey confirmation, never mints a session. Page: `www/passkey-setup.html`.
- `passkeys/api/credentials.py`: a user's own credential management (list / rename / delete) and the
  per-user `passkey_only_login` switch. Identity comes only from `frappe.session.user`.
- `passkeys/confirm.py`: the **public API** for other apps — `@passkey_protected` and the
  confirmation ceremony / grant endpoints. Treat its decorator signature as a contract.
- `passkeys/engine.py`: the crypto core — `py_webauthn` options/verify wrappers plus app-side
  policy. The only place a top-level `import webauthn` is allowed.
- `passkeys/policy.py`: RP ID / origin resolution, from pinned config at enable time — never from a
  guest path, never from `Host` / `X-Forwarded-*` headers.
- `passkeys/state.py`: the single-use `passkeys:*` ceremony / sudo / grant / uv-setup store. Raw
  `redis.Redis` ops, JSON values, single owner, atomic single-use consume.
- `passkeys/session.py`, `passkeys/auth_hooks.py`, `passkeys/boot.py`, `passkeys/cookie_determinism.py`:
  the hook-path modules (sudo-window seed/clear; `passkey_only_login` veto + System Settings guard;
  boot flag, nudge state, and the enforcement rung, scope and per-user state; `after_request`
  sid-reseed strip). All `webauthn`-free by rule.
- `passkeys/posture.py`, `passkeys/enforcement_admin.py`: the admin security-posture verdict (pure
  `classify_posture` + config-reading builder) and the System-Manager-only stuck-user recovery
  endpoints (per-user exemption, grace reset).
- `passkeys/notifications.py`: credential-change emails, the Activity Log rows and risk events
  (`passkeys:<event>`, public names) and the incapable-device admin advisory. `webauthn`-free;
  DocType events call it.
- `passkeys/request_security.py`, `rp_admin.py`, `aaguid.py`, `recovery.py`: guest rate limits (IPv6
  /64) and argument normalization; RP-change impact and stale-passkey removal; AAGUID → provider
  name; console-only lockout recovery.
- `passkeys/well_known.py`: guest-readable well-known documents (Android `assetlinks.json`, iOS
  `apple-app-site-association`, W3C `passkey-endpoints`).
- `passkeys/passkeys/doctype/`: persisted domain objects — `passkey_settings` (the single config
  doctype; its controller also exposes two whitelisted reads, `get_resolved_rp_id` /
  `get_security_posture`), `webauthn_credential`, `webauthn_user_handle`, `passkey_enforcement_role`.
- `passkeys/shims/`: `login_page.py` and `portal_nudge.py` — conditional asset delivery — and
  `guest_translations.py`, the guest catalog behind `get_app_translations`; all fold away on the
  core merge.
- Tests: `passkeys/tests/` (Python server suite + `fake_webauthn.py` browserless mode),
  `passkeys/tests/js/*.test.js` (dependency-free `node --test` client logic), and
  `cypress/integration/*.cy.js` (browser end-to-end).
- Docs: `docs/` (operator-facing) and `docs/upstream/` (the core-adoption proposal, its validation
  checklist and mapping — update it when you change a seam core would inherit).

## Design Expectations

The app is layered, not an object graph. Respect the layers:

1. **Wire** — `passkey.py`, `api/*`, `confirm.py`, `well_known.py`, `enforcement_admin.py`.
   Whitelisted, method-scoped (`POST` for actions; `GET` only for the guest-readable well-known
   documents, the translations catalog and `get_page_state`; `allow_guest` only where a guest ceremony needs it), typed
   errors out. Parse, authorize,
   rate-limit, delegate — no crypto orchestration inline.
2. **Domain** — `engine` (verify), `ceremony` (shared ceremony steps), `errors` (typed errors),
   `policy` (RP/origin), `state` (single-use store), `posture`
   (verdict), `confirm` / `session` (grants + sudo window), `install` (guards). New behavior lives
   here.
3. **Persistence** — the four DocTypes. `Passkey Settings` is the single owner of the enable flags
   and RP/origin config; do not scatter that state.
4. **Attachment** — `hooks.py` + `shims/` + `public/js/*.bundle.js`. Thin glue.

Load-bearing invariants (do not weaken without a security review): one owner for state; single-use,
atomic, fail-closed ceremony/grant consumption; RP ID / origins from pinned config at enable time,
never from headers; hook-path modules import no `webauthn`.

## Code Taste

Frappe house style: **tabs**, double quotes, `ruff` config in `pyproject.toml` — do not reformat to
spaces. These rules apply to any change here:

- Clean over clever. Prefer explicit config over implicit behavior.
- Keep functions small (~25 lines is a target, not a reason to split readable code) and cyclomatic
  complexity low. Keep files roughly 100–500 lines; when a folder grows, group related files into a
  subfolder instead of adding more same-prefix modules. Long by design — don't split them, and don't
  let them grow further: the wire modules that fold into `frappe/passkey.py` on the core merge
  (`passkey.py`, `confirm.py`, `install.py`) and the load-order-bearing client bundles
  (`passkey_common`, `passkey_login`, `passkey_desk`, `passkey_manage_common` `.bundle.js`).
- Avoid abbreviations. Use the standard library and existing repo helpers before new logic. Reuse
  existing patterns; write as little new code as the change needs; delete or simplify before adding.
- Keep comments and docstrings terse — explain only what the code doesn't already say. No banner
  comment at the top of a file; use a short module/class/method docstring. Put "why this changed" in
  the commit message, not inline.
- Keep one owner for state that can drift out of sync. Keep temporary state scoped — don't let it
  leak across module boundaries.
- Fail loudly, near the bug. Don't hide corrupt or partial state behind a broad `try/except` or
  fallback. Retry only operations that are safe to repeat.
- A `frappe.log_error` in a request that raises afterwards (here or in a caller), during a GET, or
  in an `after_request` hook passes `defer_insert=True`, or the request's rollback discards the
  row. The cost: the deferred row needs the scheduler to land, and it is lost when the cache is
  down.
- Name boolean-returning helpers with `is_` / `has_`. Prefer a `@property` for a no-argument
  noun-like value; use `get_<noun>()` for argument-taking or multi-step work.
- Default to public functions/methods. Use a leading underscore only for raw parsing,
  security-sensitive validation, or genuinely internal plumbing — not because a helper currently has
  one caller. Don't split into more helpers than the change needs; a single-use one-liner often
  reads better inline.

## Working Rules

- The branch model is `CONTRIBUTING.md`'s: every change lands on `develop`; `version-15` /
  `version-16` are `develop` plus one version-number commit, moved forward at release (never
  cherry-picked, never force-pushed). One feature-detecting codebase — never write version-forked
  logic. Why: per-branch cherry-picks drifted the lines apart and risked a fix missing from one;
  the detection checks cost about 1% of the code, mostly in tests. Split a line off only when one
  version needs a genuinely different feature or design (not just a renamed API), or when a
  version goes maintenance-only (e.g. `version-15` once v17 ships). Re-check this at each new
  Frappe major.
- Before a bug fix, find the root cause first — don't loosen a test to match new behavior.
- Run the gates before pushing (exact invocations in `CONTRIBUTING.md` and `.github/workflows/ci.yml`):
  `pre-commit run --all-files` (ruff import-sort / lint / format — CI checks, does not fix);
  the server-test wrapper in `CONTRIBUTING.md` (Python suite plus result validation);
  `node --test passkeys/tests/js/*.test.js` (client-logic suite); the Cypress run — keep
  `cypress.config.js` at `retries: 0` and `testIsolation: true`; and the Semgrep step exactly as
  `ci.yml`'s Lint job runs it (the pinned Frappe rules), which pre-commit doesn't cover.
- A local pass is not CI green. Before calling a branch or release green, confirm the CI workflow
  itself ran and passed on every branch (a Pages deploy run is not CI). Reproduce a CI-only failure
  locally on a CI-like site (fresh default settings, non-`.localhost` site name) instead of iterating
  on CI, and don't call it flaky until you have found the mechanism.
- Frappe core DOM and endpoints differ between maintenance branches: UI specs feature-detect. When
  diagnosing a run, read the Frappe source at the exact ref that run used (the pinned commit in
  `ci.yml`, or the branch tip for an upstream-drift run), not a local bench snapshot.
- Which URL goes where: the product page `https://andrometiq.com/software/passkey/` fills
  website/homepage fields; the explainer `https://andrometiq.com/software/passkey/why-passkeys-are-safer/`
  is only for "why passkeys are safer" links (posture panel, README/docs); the docs site
  `https://andrometiq.github.io/frappe-passkeys/` fills documentation fields.
- **Security reports.** `SECURITY.md` promises one thing: high and critical issues are fixed on
  both release lines within 30 days of the report. Don't add other response-time promises. At the
  start of a maintainer session, once 3 days have passed since the last check, check every place a
  report can arrive: private vulnerability reports, issues and pull requests, Dependabot and code
  scanning alerts, and the app's forum thread. An open high or critical report is that session's
  first job.
- **Version numbers follow `RELEASES.md`.** Every release raises the last number on both lines.
  Public API (`RELEASES.md` §Public API) is retired in two releases, and the release that removes a
  name raises the middle number. `passkeys/tests/test_public_api.py` and
  `.github/helper/public_api_release_check.sh` enforce this: when either fails, do what its message
  says; never edit the snapshot only to make it pass.
- This repo is **public and upstream-bound**. Keep every committed file generic and free of secrets
  and personal data; CI runs a `gitleaks` secret scan over full history. Never weaken a security
  gate to make a test pass.
- Agents push, tag or release only on a maintainer's explicit word for that action, and scan the
  commits for private data before every push.
- Keep docs concise and current in the same change as the behavior: operators need the workflow
  and the security consequence quickly (`docs/`). Security model: `docs/security.md`. Core-merge
  contract: `docs/upstream/` — update it in the same change when you touch a seam core would inherit.
