# Contributing to Passkeys for Frappe

Thanks for helping. This app is a delivery vehicle for a native Frappe implementation
(see [`docs/upstream/`](docs/upstream/)), so contributions are held to the standard of code that
could land in `frappe/frappe`: one feature-detecting codebase, no monkeypatching, server-side
enforcement, and a test for every behaviour.

## Reporting issues

- Search [existing issues](https://github.com/Andrometiq/frappe-passkeys/issues) first; open one
  issue per bug or request.
- **Bugs** need the Frappe version, exact reproduction steps, what you expected, what happened, and a
  screenshot or short screencast where it helps.
- **Security vulnerabilities must not go in public issues** — follow the private disclosure process
  in [`SECURITY.md`](SECURITY.md).
- General "how do I…" questions belong on the [Frappe forum](https://discuss.frappe.io) or Stack
  Overflow (tag `frappe`), not the issue tracker.

## Development setup

```bash
# Pick the branch you are targeting: develop, version-16, or version-15
bench get-app --branch develop https://github.com/Andrometiq/frappe-passkeys
bench --site <site> install-app passkeys
bench --site <site> set-config allow_tests 1 --parse   # the test runners refuse without it
cd apps/passkeys
pre-commit install
```

The Cypress suite also needs `bench --site <site> set-config developer_mode 1 --parse`. Without
`allow_tests` the server wrapper below reports "missing or unrecognized unittest run summary".

Run the suites before you push. CI runs the server and Cypress suites against each reviewed, pinned
Frappe commit (v15, v16, and develop). The daily Upstream Drift workflow runs `develop` against the
moving Frappe version-15 and version-16 tips and fails when upstream drift breaks a suite; the
Frappe develop-tip result is reported without failing the run. Neither changes the supported release
range:

```bash
# From the bench root: also verifies the runner's result, not just its exit status
bash apps/passkeys/.github/helper/run_server_tests.sh <site>
# From the app directory:
node --test passkeys/tests/js/*.test.js            # dependency-free client-logic suite
# Cypress end-to-end: see .github/workflows/ci.yml for the exact invocation
```

Run Cypress on the Chrome for Testing version `ci.yml` pins. Under Chrome or Chromium 158 the
Cypress 13 that `bench run-ui-tests` installs stops at the second spec with "* is not a valid URL";
a single spec still runs.

The Quickstart spec opens the site at `http://localhost:<port>`, so the bench must serve the test
site for any host name: run `bench use <site>` before `bench start`. Set the test site's `host_name`
to the address Cypress opens (CI uses `http://test_site:8000`): an `http://` origin is trusted only
as the site's own `host_name` origin, or as `http://localhost` or `http://127.0.0.1` under
`developer_mode`.

The server wrapper compares committed settings and test fixtures with the site's baseline before
the run and names any changes. It checks cleanup even when tests fail and preserves the suite's
failure status. To check one module, append `--module passkeys.tests.test_install` to the wrapper
command. Run it from the bench root on a clean, dedicated test site, without concurrent writers.
Additions, changed contents and removals all fail the guard; a dirty baseline is not cleaned by
this command. The shared scopes include all Passkey/System Settings Singles, all `__default`
rows (including `lang`), complete enforcement-role children and complete owned fixture rows.

All integration tests import `IntegrationTestCase` from `passkeys.tests.compat`. Overrides of
`setUpClass` must call `super().setUpClass()` before mutation. Its finalizer rolls back pending
test writes first, deletes newly committed fixtures, restores raw settings scopes, commits only
that cleanup, then clears Frappe caches. Cleanup failures surface as test errors. In a new test,
arrange Passkey or System Settings with `compat.arrange_settings` (or protect fields a `save()`
writes with `compat.keep_settings`). Both restore the exact rows after the test without committing.
Write a settings single directly only to test a read that skips the cache, on a field the test
already arranged. Some older modules still write settings directly and restore them by hand; move
them over when you change them. Make a test user with `factories.make_user(self)`, which deletes it
after the test; delete other fixtures permanently to avoid archives. The finalizer reports restored
scopes and deleted fixture counts with the responsible class.

## Browserless WebAuthn test mode

Most of the Python suite exercises the *real* ceremonies without a browser through a bench-guarded
fake-service layer, `passkeys/tests/fake_webauthn.py`: real server-minted challenges, the unmodified
`py_webauthn` verifier, and every app-side check, driven by a deterministic software authenticator
(`SoftAuthenticator`). It is reusable — adopt it in your own app's CI to test passkey flows headlessly.

```python
from passkeys.tests import fake_webauthn

# register → login (discoverable) → delete, all through the real verify paths:
report = fake_webauthn.round_trip()
assert report["session_matches"] and report["credential_gone"]

# or enrol a committed passkey for a specific user to seed a fixture:
fake_webauthn.enable()                       # point settings at a test RP + origin
fake_webauthn.enroll(user="alice@example.com")
```

Every whitelisted entry point calls `_guard()` first (`frappe.only_for("System Manager")` plus a
`flags.in_test` or (`developer_mode` and `allow_tests`) check), so it is reachable only by a System Manager on a dev/test
bench — never in production, never by a guest — and folds away with `shims/` on the core merge. Two
invariants keep it safe:

- **It adds no skip-verification path.** Nothing touches `engine.py`; the authenticator emits
  spec-valid payloads that pass the *unmodified* verifier, so a tampered assertion is still rejected.
- **It skips only the save checks.** A ceremony still trusts a stored origin only when a save would
  accept it (HTTPS, or `http://localhost` and `http://127.0.0.1` under `developer_mode`), plus the site's own `host_name`
  origin; the ceremony-time `expected_origin` check the verifier enforces is fully intact.

**Only on a local or CI bench.** A passkey enrolled through `fake_webauthn.enroll` uses a key
anyone can derive from this repo's seeds. The Cypress helpers are a separate module,
`passkeys/tests/ui_test_helpers.py`, whose `_guard` both modules use: with `developer_mode` and
`allow_tests` both on, any guest can call its `clear_all_test_sessions` and sign every user out.

## Branches

The code is a single feature-detecting codebase; the branches mirror `frappe/frappe` so users
install the line that matches their Frappe version.

| Branch | For |
| --- | --- |
| `develop` | All changes, and the target for every pull request. |
| `version-16` | The Frappe v16 line: `develop` plus one commit that sets its version number and Frappe range. |
| `version-15` | The Frappe v15 line: `develop` plus one commit that sets its version number and Frappe range. |

Open every pull request against `develop`; changes are tested against Frappe v15, v16 and
`develop` in CI. A release moves the version branches forward to `develop` (maintainers do this;
it never needs a force-push):

```bash
git merge -s ours version-15 version-16 -m "chore: join release lines"   # on develop, keeps develop's tree
git checkout -B version-15 develop   # then set __version__ = "15.x.y" and frappe = ">=15.108.0,<16.0.0"; commit "chore(release): 15.x.y"
git checkout -B version-16 develop   # then set __version__ = "16.x.y" and frappe = ">=16.18.3,<17.0.0"; commit "chore(release): 16.x.y"
bash .github/helper/aaguid_freshness.sh   # provider names fresh enough to ship (docs/aaguid-map.md); needs `gh auth login`
bash .github/helper/public_api_release_check.sh "$(git describe --tags --abbrev=0 --match 'v16.*' version-16)" 16.x.y   # public API kept, or retired as RELEASES.md says
# Release audit steps 1 and 3-6 (see Releases) on the two release commits; push only if they pass
git push origin develop version-15 version-16
```

Once CI passes on both version branches and the [release audit](#release-audit) says GO, tag each
release commit and publish a GitHub release for each tag, with that version's changelog section as
its notes. Frappe's update check reads these releases.

```bash
git tag -a v15.x.y version-15 -m "15.x.y"
git tag -a v16.x.y version-16 -m "16.x.y"
git push origin v15.x.y v16.x.y
gh release create v16.x.y --verify-tag --title "16.x.y" --notes-file notes.md --latest
gh release create v15.x.y --verify-tag --title "15.x.y" --notes-file notes.md --latest=false
```

`develop` keeps the full `frappe = ">=15.108.0,<18.0.0"` range under
`[tool.bench.frappe-dependencies]` in `pyproject.toml`. Each release commit narrows it to its own
line, because the Frappe Cloud Marketplace requires a release's advertised Frappe range to equal
that range in its release commit.

If a line ever needs code that a feature check in `develop` cannot express, it stops following
`develop` and takes its own fix commits instead.

## Translations

`passkeys/locale/main.pot` lists the strings Frappe's extractor finds (literal `_()` and `__()`
calls). `babel_extractors.csv` sends `passkeys/public/js` through `passkeys/translation_extractor.py`,
which also reads literal `t()` and `tr()` calls and `N_()`. In a bundle, pass screen text to
`__()`/`t()` as a literal; wrap a table string that is translated later, by key, in `N_()`, which
returns it unchanged.

Regenerate the template whenever screen text changes, and commit it with the change. From the bench
root:

```bash
bench generate-pot-file --app passkeys
# For a bench that links apps/passkeys to a checkout elsewhere:
env/bin/python apps/passkeys/scripts/generate_pot.py
```

`test_translation_template` fails when a string the extractor finds is missing from the template, and
`passkey_translation_template.test.js` when a string in the bundles' text tables is. Neither sees a
string passed to `__()` or `t()` through a variable that isn't wrapped in `N_()`, so wrap those.

## Words on screen

Use one word per idea in every string, label and doc:

- add a passkey (not create, set up, enroll or register)
- sign in (not log in or login); field labels and core's own labels keep their names
- covered (not in scope / in-scope)
- skips: the times a person can choose "Remind me later" (not grace logins or sign-ins left)
- passkey requirement (not enrollment enforcement)
- System Managers (not privileged users or Administrators)
- When a message sends the admin to a core setting, quote core's label exactly:
  'Enable Two Factor Auth', not "two-factor sign-in".

`passkey_manage_common.test.js` checks the client text tables against this list.

## Commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/), matching `frappe/frappe`:

```
type(optional-scope): short imperative summary

Optional body explaining what changed and why — the diff already shows how.
Wrap it at about 72 columns.

Closes #123
```

- **type** is required and lowercase, one of:
  `build`, `chore`, `ci`, `deprecate`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style`,
  `test`.
- **scope** is optional and free-form (e.g. `fix(login): …`).
- Keep the summary concise and imperative ("add", not "added").
- `feat` and `fix` decide the changelog section, so classify accurately. They don't pick the
  version number: every release raises the last number, and only a removed or renamed public API
  raises the middle one ([RELEASES.md](RELEASES.md#what-a-version-number-means)).
- Reference issues in the footer with `Closes #123`; flag incompatibilities with `BREAKING CHANGE:`.

No `Signed-off-by` / DCO, CLA, or co-author trailer is required — a clear conventional message is all
that's asked.

## Pull requests

- Target the right branch (above) and give the PR a Conventional-Commits-style title.
- All tests pass locally (server, JS unit, and Cypress) and `pre-commit` is clean.
- New behaviour is covered by tests; business logic and validation stay server-side.
- Update the relevant docs under [`docs/`](docs/) when behaviour changes.
- For authentication, migration, origin-policy, or lifecycle changes, update
  [`CHANGELOG.md`](CHANGELOG.md) and the operator docs ([`docs/operations.md`](docs/operations.md),
  [`docs/recovery.md`](docs/recovery.md)) that cover the changed risk.
- Keep each changelog bullet to about two lines: what changed for an operator or integrator, and
  what they must do. The reason goes in the commit message.
- Link the issue you close with `Closes #123`.

## Releases

Only maintainers publish releases. A green test run is necessary but not sufficient: tag only
after the [release audit](#release-audit) says GO. Refresh the provider-name snapshot first
(`python3 scripts/refresh_aaguid_map.py`, [`docs/aaguid-map.md`](docs/aaguid-map.md)) and run
`.github/helper/aaguid_freshness.sh` before pushing the release branches (it calls the GitHub API
through `gh`: sign in with `gh auth login` first); their CI runs it again
and fails when the snapshot misses an upstream change older than 30 days.

Pick the version number by [RELEASES.md](RELEASES.md#what-a-version-number-means).
`passkeys/tests/test_public_api.py` fails when public API disappears from the code or docs, and
`.github/helper/public_api_release_check.sh` fails when a release removes a public name without a
deprecation release before it and a raised middle number.

Do not describe `develop`, an untagged commit, or an upstream-tip compatibility run as production-ready.
Record exact refs and dates when a document intentionally captures a test snapshot; otherwise avoid
test counts and commit hashes that become stale as soon as the tree changes.

Dependabot opens one grouped update PR per ecosystem (GitHub Actions, pre-commit, Python) each
week, only for releases at least 7 days old. Maintainers merge them into `develop` like every other
change once CI is green; the version branches pick them up at the next release.

### Release audit

Audit the exact commits you will tag: the two release commits, by hash. Hashes don't change on
push, and the push is what ships (operators upgrade with `git pull` on the branch), so run steps 1
and 3-6 on the locally cut commits before the release push. Only step 2 sits between the push and
the tag. Record GO or NO-GO, with both hashes, in your local work log (`WORKLOG.md`, which git
ignores); don't commit an audit file. Tag only on GO. On NO-GO, fix it on `develop`, cut the
release again and audit the new hashes.

1. The working tree is clean, and `git diff develop version-15` and `git diff develop version-16`
   each show only that line's version number and Frappe range.
2. After the push: every CI job passed on both exact commits, and the App assets workflow built
   the archive for each (a run for an earlier commit doesn't count). CI runs every gate in [Development setup](#development-setup).
3. A full scan of the history being published finds no secrets and no personal data (for secrets,
   `gitleaks git --redact --log-opts=--all`, the scan CI runs after the push).
4. A reviewer who wrote none of it reviews the whole diff since the last release tag. For changes
   written with an AI model, a different model reviews them.
5. A security pass covers every change in that diff to sign-in, ceremonies, grants, RP ID or origin
   checks, rate limits and hook-path imports.
6. The changelog section covers every user-visible change in that diff, with Upgrade notes for
   anything an operator or integrator must act on.

## Code style

`pre-commit` is the style gate: **Ruff** (import sort, lint, format) for Python plus the standard
whitespace / JSON / TOML / YAML hooks. Run `pre-commit run --all-files` before pushing — CI checks
formatting and does not fix it for you.

CI also runs Semgrep with Frappe's rules. A `# nosemgrep: <rule>` marker must sit on a line that
really is safe (for example a guest endpoint that is rate-limited and verifies a signature); say why
in the PR. Whitelisted parameters that the function validates itself are hinted `object`: a narrower
hint makes Frappe coerce or reject the value before the endpoint's own fail-closed check runs.

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
