# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""J2 — the browserless WebAuthn TEST MODE (:mod:`passkeys.tests.fake_webauthn`).

Proves the fake-service round-trip runs through the REAL verify paths (a full
register → login → delete without a browser), that verification is genuinely on
(a tampered assertion is rejected — there is no skip-verification door), and that
the guard + the direct settings write behave exactly as the security musts
require."""

import inspect
import sys
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

import frappe
from frappe.auth import CookieManager
from frappe.utils import set_request

from passkeys import engine, passkey, policy, state
from passkeys.tests import fake_webauthn, ui_test_helpers
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	IntegrationTestCase,
	bust_system_settings_cache,
	enforce_only_for,
	flush_settings_cache,
)
from passkeys.tests.factories import make_user
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url, b64url_decode

_SETTINGS_FIELDS = (
	"login_with_passkey",
	"passkey_as_second_factor",
	"passkey_rp_id",
	"passkey_origins",
)


class FakeWebAuthnTestModeTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self._snapshot = frappe.db.get_singles_dict("Passkey Settings")
		# The round-trip tests delete the sole credential of a password-capable user; a
		# disable_user_pass_login=1 left by an earlier module — committed, or merely cached
		# on frappe.local.system_settings (which the runner's rollback does not clear) —
		# would trip the last-credential guard here. Arrange AND cache-bust a clean
		# login-policy baseline so the test never depends on leaked global state.
		self._ss_disable = frappe.db.get_single_value("System Settings", "disable_user_pass_login")
		self._set_disable_user_pass_login(0)

	def _set_disable_user_pass_login(self, value):
		frappe.db.set_single_value("System Settings", "disable_user_pass_login", value)
		bust_system_settings_cache()

	def tearDown(self):
		# round_trip / verify_login mint a session via login_as, which COMMITS mid-test —
		# settings writes + any credential/handle/user rows then survive the runner's
		# rollback. Restore + sweep AFTER the rollback and commit so nothing leaks into the
		# bench or trips the global unique index on a later test.
		super().tearDown()
		frappe.set_user("Administrator")
		# Faithful restore (never `or 0` — that writes a literal "0" into the text rp/origin
		# fields, which this committing tearDown would then leak into the shared single).
		for field in _SETTINGS_FIELDS:
			frappe.db.set_single_value("Passkey Settings", field, self._snapshot.get(field))
		flush_settings_cache()
		frappe.db.sql("delete from `tabWebAuthn Credential` where user like 'passkey-test-%%'")
		frappe.db.sql("delete from `tabWebAuthn User Handle` where user like 'passkey-test-%%'")
		for user in frappe.get_all("User", filters={"email": ["like", "passkey-test-%"]}, pluck="name"):
			delete_fixture("User", user, force=1, ignore_permissions=True, delete_permanently=True)
		self._set_disable_user_pass_login(self._ss_disable)
		frappe.db.commit()

	# ---- the deliverable: a full round-trip through the real verify paths ----

	def test_full_round_trip_register_login_delete(self):
		report = fake_webauthn.round_trip()
		# registration persisted a real row via the unmodified verifier
		self.assertTrue(report["registered"])
		# the discoverable login resolved the SAME user and minted its session
		self.assertTrue(report["session_matches"])
		self.assertEqual(report["logged_in_as"], report["user"])
		# the assertion's sign_count (5) advanced the stored counter — the real
		# verify_authentication ran, not a stub
		self.assertEqual(report["sign_count"], 5)
		# the sudo-gated delete removed it
		self.assertEqual(report["deleted"], report["registered"])
		self.assertTrue(report["credential_gone"])

	def test_round_trip_supports_ed25519(self):
		# The SoftAuthenticator covers ES256 + Ed25519; drive the whole pipeline on EdDSA.
		report = fake_webauthn.round_trip(alg=-8)
		self.assertTrue(report["session_matches"])
		self.assertTrue(report["credential_gone"])

	# ---- enroll as a standalone helper -----------------------------------

	def test_enroll_gives_a_user_a_passkey(self):
		# enrol for a named user from the System Manager session (the ceremony runs as the
		# target; the credential is committed, and the tearDown sweep reclaims it).
		fake_webauthn.enable()
		user = make_user()
		result = fake_webauthn.enroll(user=user, seed="standalone")
		self.assertTrue(frappe.db.exists("WebAuthn Credential", result["name"]))
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", result["name"], "user"), user)
		self.assertTrue(result["handle"])

	# ---- verification is REAL (must #3: no skip-verification door) -----------

	def test_tampered_assertion_is_rejected_by_the_real_verifier(self):
		"""A fake authenticator that signs the WRONG challenge is rejected by the
		unmodified verifier — the test mode adds no accept-anything path; it only
		generates spec-valid payloads. The credential resolves (handle aligned), so the
		ONLY reason this fails is genuine signature/challenge verification."""
		fake_webauthn.enable()
		user = make_user()
		reg = fake_webauthn.enroll(user=user, seed="tamper")
		auth = SoftAuthenticator(seed="tamper")
		auth.user_handle = b64url_decode(reg["handle"])

		frappe.set_user("Guest")
		ip = frappe.generate_hash(length=12)

		def _request(binder=None):
			headers = [("Cookie", f"{state.BINDER_COOKIE}={binder}")] if binder else None
			set_request(method="POST", path="/api/method/passkeys.passkey.begin_login", headers=headers)
			frappe.local.cookie_manager = CookieManager()
			frappe.local.request_ip = ip
			frappe.local.form_dict = frappe._dict()

		_request()
		begun = passkey.begin_login()
		set_cookie = frappe.local.cookie_manager.cookies.get(state.BINDER_COOKIE)
		binder = set_cookie["value"] if set_cookie else None
		# sign a DIFFERENT challenge than the one begin_login minted
		bogus_challenge = b64url(b"\x11" * 32)
		self.assertNotEqual(bogus_challenge, begun["options"]["challenge"])
		assertion = auth.assertion(
			challenge_b64=bogus_challenge,
			rp_id=fake_webauthn.DEFAULT_RP_ID,
			origin=fake_webauthn.DEFAULT_ORIGIN,
			sign_count=3,
		)

		_request(binder=binder)
		with self.assertRaises(frappe.AuthenticationError) as rejected:
			passkey.verify_login(begun["state_id"], assertion)
		self.assertIs(type(rejected.exception), frappe.AuthenticationError)
		self.assertIsInstance(rejected.exception.__cause__, engine.AuthenticationVerificationFailed)
		# no session was minted — verification genuinely gated the login
		self.assertEqual(frappe.session.user, "Guest")

	# ---- must #4: the direct write skips the save checks, not the ceremony's --

	def test_a_direct_write_cannot_widen_the_origins_a_ceremony_trusts(self):
		"""``enable`` stores an ``http://*.localhost`` origin a normal ``.save()`` would
		refuse. The ceremony trusts a stored origin only when a save would accept it, so
		it is not trusted at sign-in either."""
		rp_id = "passkeys.localhost"
		origin = "http://passkeys.localhost:8000"

		# the real enable-time validator refuses this http origin (validator intact)
		doc = frappe.get_doc("Passkey Settings")
		doc.login_with_passkey = 1
		doc.passkey_rp_id = rp_id
		doc.passkey_origins = origin
		with self.assertRaises(frappe.ValidationError):
			doc.save(ignore_permissions=True)
		flush_settings_cache()

		# the test-mode path writes it directly; the ceremony's allow-list leaves it out
		with patch.dict(frappe.conf, {"host_name": "", "developer_mode": 1}):
			fake_webauthn.enable(rp_id=rp_id, origin=origin)
			settings = frappe.get_doc("Passkey Settings")
			self.assertEqual(settings.passkey_origins, origin)
			self.assertNotIn(origin, policy.resolve_expected_origins(settings, rp_id))
			self.assertIsNone(policy.get_site_rp_id(settings))

	# ---- explicit test-site guard --------------------------------------------

	def test_guard_refuses_a_non_system_manager(self):
		user = make_user()
		self.addCleanup(
			delete_fixture, "User", user, force=1, ignore_permissions=True, delete_permanently=True
		)
		frappe.set_user(user)
		self.addCleanup(frappe.set_user, "Administrator")
		# the role gate, outside test mode, with both site flags otherwise valid
		with self._outside_test_mode(developer_mode=1, allow_tests=1):
			with self.assertRaises(frappe.PermissionError):
				ui_test_helpers._guard()

	def test_guards_reject_when_both_site_flags_are_disabled(self):
		with self._outside_test_mode(developer_mode=0, allow_tests=0):
			with self.assertRaisesRegex(frappe.ValidationError, "both developer_mode and allow_tests"):
				ui_test_helpers._guard()

	def test_guards_reject_developer_mode_without_allow_tests(self):
		with self._outside_test_mode(developer_mode=1, allow_tests=0):
			with self.assertRaisesRegex(frappe.ValidationError, "both developer_mode and allow_tests"):
				ui_test_helpers._guard()

	def test_guards_reject_allow_tests_without_developer_mode(self):
		with self._outside_test_mode(developer_mode=0, allow_tests=1):
			with self.assertRaisesRegex(frappe.ValidationError, "both developer_mode and allow_tests"):
				ui_test_helpers._guard()

	def test_guards_accept_developer_mode_with_allow_tests(self):
		with self._outside_test_mode(developer_mode=1, allow_tests=1):
			ui_test_helpers._guard()

	def test_every_test_helper_endpoint_refuses_outside_a_test_site(self):
		helpers = sorted(
			(
				fn
				for module in (fake_webauthn, ui_test_helpers)
				for fn in vars(module).values()
				if callable(fn) and fn in frappe.whitelisted
			),
			key=lambda fn: f"{fn.__module__}.{fn.__name__}",
		)
		self.assertIn(fake_webauthn.enroll, helpers)
		self.assertIn(ui_test_helpers.clear_all_test_sessions, helpers)
		# A helper that ran past a broken guard must leave nothing behind: no commit (this class's
		# tearDown commits), no rewritten site_config.json, and its writes rolled back.
		frappe.db.savepoint("helper_walk")
		try:
			with (
				self._outside_test_mode(developer_mode=0, allow_tests=0),
				patch.object(frappe.db, "commit"),
				patch("frappe.installer.update_site_config"),
				ExitStack() as callees,
			):
				# round_trip calls enable: the gate's message from enable's guard must not pass for
				# round_trip's own. A helper reached from another one fails the row instead.
				for fn in helpers:
					callees.enter_context(
						patch.object(
							sys.modules[fn.__module__],
							fn.__name__,
							side_effect=AssertionError(f"ran past the guard into {fn.__name__}"),
						)
					)
				for fn in helpers:
					with self.subTest(helper=f"{fn.__module__}.{fn.__name__}"):
						required = [
							p for p in inspect.signature(fn).parameters.values() if p.default is p.empty
						]
						# The gate's own message: a helper body can raise a ValidationError of its own.
						with self.assertRaisesRegex(
							frappe.ValidationError, r"developer_mode (and|\+) allow_tests"
						):
							fn(*["x"] * len(required))
		finally:
			frappe.db.rollback(save_point="helper_walk")

	def test_all_test_helper_whitelists_are_post_only(self):
		# slow_guest_echo is the ONE deliberate exception: sid_reseed_race.cy.js
		# must fire it as a Guest AND as a GET — an authenticated POST straggler
		# is CSRF-rejected before it reaches the handler, and the race it pins is
		# precisely a late-arriving cross-auth-state response. It is safe despite
		# that: gated on developer_mode + allow_tests (test_slow_guest_echo_is_flag_gated), a capped
		# no-op with no side effects, exposing nothing beyond the caller's own
		# session user. clear_all_test_sessions is also guest-callable (the
		# caller has just cleared its cookies) but stays POST-only, so it is NOT
		# an exception here; its safety is the same site gate + a body that can
		# only log users out. EVERY other test helper must stay POST-only +
		# admin-only. This asserts that invariant structurally (the set of
		# non-POST-only helpers is exactly the documented exceptions) so it
		# neither rots on a magic count nor silently admits a new guest/GET
		# helper.
		documented_exceptions = {ui_test_helpers.slow_guest_echo}
		helpers = {
			fn
			for module in (fake_webauthn, ui_test_helpers)
			for fn in vars(module).values()
			if callable(fn) and fn in frappe.whitelisted
		}
		non_post_only = {
			fn for fn in helpers if tuple(frappe.allowed_http_methods_for_whitelisted_func[fn]) != ("POST",)
		}
		self.assertEqual(
			non_post_only,
			documented_exceptions,
			"a test helper is not POST-only and is not a documented exception",
		)
		# Pin the GUEST axis too — it is the more dangerous one. Exactly two
		# helpers may be guest-callable: slow_guest_echo (the race pin) and
		# clear_all_test_sessions (the server half of test isolation; its
		# caller has just cleared its cookies). Any new allow_guest helper must
		# be documented here or this fails.
		documented_guest_exceptions = {
			ui_test_helpers.slow_guest_echo,
			ui_test_helpers.clear_all_test_sessions,
		}
		guest_helpers = {fn for fn in helpers if fn in frappe.guest_methods}
		self.assertEqual(
			guest_helpers,
			documented_guest_exceptions,
			"a test helper is guest-callable and is not a documented exception",
		)

	def test_rate_limit_reset_clears_every_app_throttle_and_nothing_else(self):
		user = "passkey-test-throttle@example.com"
		cleared = [
			state.RATE_LIMIT_PREFIX + f"set_passkey_only_login:{user}",
			state.RATE_LIMIT_PREFIX + "passkeys.passkey.begin_login:2001:db8::/64",
			state.PASSWORD_FAILURE_PREFIX + user,
			"rl:passkeys.passkey.complete_uv_setup:203.0.113.9",
		]
		kept = ["rl:frappe.auth.get_logged_user:203.0.113.9", state.CEREMONY_PREFIX + "throttle-probe"]
		for name in cleared + kept:
			frappe.cache.set(frappe.cache.make_key(name), 1, ex=60)
			self.addCleanup(frappe.cache.delete, frappe.cache.make_key(name))
		self.assertEqual(frappe.cache.exists(*cleared, *kept), len(cleared + kept))

		ui_test_helpers.clear_rate_limits()
		self.assertEqual([name for name in cleared if frappe.cache.exists(name)], [])
		self.assertEqual([name for name in kept if frappe.cache.exists(name)], kept)

	def test_host_name_restore_puts_back_the_value_before_the_first_set(self):
		"""quickstart_walk's suite baseUrl makes Cypress run its before() twice: the second
		set_host_name must not make the first one's value the one restored."""
		path = frappe.get_site_path("site_config.json")
		with open(path) as config:
			saved = config.read()
		conf = dict(frappe.local.conf)

		def put_back():
			with open(path, "w") as config:
				config.write(saved)
			frappe.local.conf.clear()
			frappe.local.conf.update(conf)

		self.addCleanup(put_back)
		before = ui_test_helpers._read_site_config().get("host_name")
		for _call in range(2):
			ui_test_helpers.set_host_name("http://localhost:8000")
		self.assertEqual(ui_test_helpers._read_site_config()["host_name"], "http://localhost:8000")
		ui_test_helpers.restore_host_name()
		config = ui_test_helpers._read_site_config()
		self.assertEqual(config.get("host_name"), before)
		self.assertNotIn(ui_test_helpers._HOST_NAME_BEFORE, config)

	def test_otp_code_helper_checks_guard_before_reading_cache(self):
		with (
			patch.object(ui_test_helpers, "_guard", side_effect=frappe.PermissionError),
			patch.object(ui_test_helpers, "_core_pending") as read,
		):
			with self.assertRaises(frappe.PermissionError):
				ui_test_helpers.get_otp_code("pending")
			read.assert_not_called()

	def test_otp_code_helper_refuses_missing_site_marker_without_reading_core(self):
		with (
			patch.object(state, "get_otp_fallback", return_value=None),
			patch.object(ui_test_helpers, "_core_pending") as read,
		):
			with self.assertRaises(frappe.PermissionError):
				ui_test_helpers.get_otp_code("foreign")
			read.assert_not_called()

	def test_otp_code_helper_refuses_different_user_without_reading_secret(self):
		with (
			patch.object(state, "get_otp_fallback", return_value={"user": "local@example.com"}),
			patch.object(ui_test_helpers, "_core_pending", return_value="foreign@example.com") as read,
		):
			with self.assertRaises(frappe.PermissionError):
				ui_test_helpers.get_otp_code("foreign")
			read.assert_called_once_with("foreign_usr")

	def _otp_code_with_clock(self, secret, times):
		"""Call get_otp_code with the helper's own clock binding replaced (never the shared module)."""
		with (
			patch.object(ui_test_helpers, "_guard"),
			patch.object(state, "get_otp_fallback", return_value={"user": "Administrator"}),
			patch.object(ui_test_helpers, "_core_pending", side_effect=["Administrator", None, secret]),
			patch.object(ui_test_helpers, "time") as clock,
		):
			clock.time.side_effect = times
			return ui_test_helpers.get_otp_code("pending"), clock.sleep

	def test_otp_code_helper_waits_for_next_step(self):
		import pyotp

		secret = "JBSWY3DPEHPK3PXP"
		totp = pyotp.TOTP(secret)
		for now, wait in ((30028, 2), (30020.5, 9.5)):
			with self.subTest(now=now):
				code, sleep = self._otp_code_with_clock(secret, [now, now + wait])
				sleep.assert_called_once_with(wait)
				self.assertEqual(code, totp.at(now + wait))
				# still valid after a gap that would have crossed the old step's boundary
				self.assertTrue(totp.verify(code, for_time=now + wait + 8))

	def test_otp_code_helper_returns_current_step_without_waiting(self):
		import pyotp

		secret = "JBSWY3DPEHPK3PXP"
		# 25 s left, and exactly OTP_CODE_MIN_VALIDITY (10 s) left: no wait
		for now in (30005, 30020):
			with self.subTest(now=now):
				code, sleep = self._otp_code_with_clock(secret, [now])
				sleep.assert_not_called()
				self.assertEqual(code, pyotp.TOTP(secret).at(now))

	def test_otp_code_helper_reads_core_pending_values(self):
		import pyotp
		from frappe import twofactor

		tmp_id = frappe.generate_hash()
		user = "Administrator"

		def drop(suffix):
			# both storage forms: site-namespaced on newer Frappe, raw on older lines
			frappe.cache.delete_value(tmp_id + suffix)
			frappe.cache.delete(tmp_id + suffix)

		for suffix in ("_usr", "_pwd", "_otp_secret", "_token"):
			self.addCleanup(drop, suffix)
		self.addCleanup(state.consume_otp_fallback, tmp_id)
		state.store_otp_fallback(tmp_id, {"user": user})
		secret = pyotp.random_base32()
		# an OTP App user who already finished setup (``{user}_otplogin``), as the UI
		# scaffolding arranges; newer core adds an email step before first setup
		with (
			patch.object(twofactor, "get_default", return_value=1),
			patch.object(twofactor, "get_verification_method", return_value="OTP App"),
			patch.dict(frappe.form_dict, {"pwd": "test-password"}),
		):
			twofactor.cache_2fa_data(user, 123456, secret, tmp_id)
		with patch.object(twofactor, "get_default", return_value=1):
			# real clock end to end: the helper leaves the code valid long enough for core
			code = ui_test_helpers.get_otp_code(tmp_id)
			self.assertTrue(twofactor.confirm_otp_token(frappe._dict(user=user), code, tmp_id))
		self.assertEqual(state.get_otp_fallback(tmp_id), {"user": user})
		for method in ("Email", "SMS"):
			with (
				self.subTest(method=method),
				patch.object(twofactor, "get_verification_method", return_value=method),
				patch.dict(frappe.form_dict, {"pwd": "test-password"}),
			):
				twofactor.cache_2fa_data(user, 123456, secret, tmp_id)
				with self.assertRaisesRegex(frappe.ValidationError, "Only OTP App"):
					ui_test_helpers.get_otp_code(tmp_id)
		drop("_token")
		drop("_otp_secret")
		with self.assertRaisesRegex(frappe.ValidationError, "No pending OTP"):
			ui_test_helpers.get_otp_code(tmp_id)

	def test_slow_guest_echo_is_flag_gated(self):
		# The one guest-callable GET helper must be inert off a developer_mode +
		# allow_tests site — the deterministic-cookie flag alone does not open it.
		with patch.dict(
			frappe.conf,
			{"passkeys_deterministic_test_cookies": 1, "developer_mode": 0, "allow_tests": 0},
		):
			with self.assertRaisesRegex(frappe.ValidationError, "developer_mode"):
				ui_test_helpers.slow_guest_echo(delay=0)

	def test_clear_all_test_sessions_is_flag_gated(self):
		# The session-wipe helper is guest-callable; off a developer_mode + allow_tests
		# site it must refuse, so a production site can never be mass-logged-out by a
		# guest POST — not even one that carries the deterministic-cookie flag. The
		# STRING "0" case is load-bearing: `set-config <flag> 0` without --parse stores
		# a string, and a bare-truthy gate would keep the endpoint enabled.
		for off in (0, "0"):
			for other in (1, off):
				with self.subTest(off=off, other=other):
					with patch.dict(
						frappe.conf,
						{
							"passkeys_deterministic_test_cookies": 1,
							"developer_mode": other,
							"allow_tests": off,
						},
					):
						with self.assertRaisesRegex(frappe.ValidationError, "developer_mode"):
							ui_test_helpers.clear_all_test_sessions()

	def test_clear_all_test_sessions_wipes_db_and_cache(self):
		# A server session must be gone from both the table and the cache after the wipe.
		sid = frappe.generate_hash()
		Sessions = frappe.qb.DocType("Sessions")
		(
			frappe.qb.into(Sessions)
			.columns(Sessions.sid, Sessions.user, Sessions.sessiondata, Sessions.lastupdate, Sessions.status)
			.insert((sid, "Administrator", "{}", frappe.utils.now(), "Active"))
		).run()
		frappe.cache.hset("session", sid, {"user": "Administrator", "data": {"user": "Administrator"}})
		# A cache entry with no row: only the whole-cache clear reaches it.
		orphan = frappe.generate_hash()
		frappe.cache.hset("session", orphan, {"user": "Administrator", "data": {"user": "Administrator"}})
		self.addCleanup(frappe.set_user, "Administrator")
		self.addCleanup(frappe.cache.hdel, "session", sid)
		self.addCleanup(frappe.cache.hdel, "session", orphan)
		with patch.dict(frappe.conf, {"developer_mode": 1, "allow_tests": 1}):
			out = ui_test_helpers.clear_all_test_sessions()
		self.assertEqual(out["remaining"], 0)
		self.assertGreaterEqual(out["cache_purged"], 2)
		self.assertIsNone(frappe.cache.hget("session", sid))
		self.assertIsNone(frappe.cache.hget("session", orphan))
		self.assertFalse(frappe.qb.from_(Sessions).select(Sessions.sid).where(Sessions.sid == sid).run())
		# The wipe also sets core's per-session update marker for the wiped sid.
		self.assertTrue(frappe.cache.hget("last_db_session_update", sid))

	def test_clear_all_test_sessions_sees_a_login_committed_after_the_request_began(self):
		# A login on another connection commits after this request's first read. Under
		# REPEATABLE READ the wipe must still find and delete it, not leave it for the count.
		frappe.db.sql("select count(*) from tabSessions")
		sid = frappe.generate_hash()
		conf = frappe.conf
		other = frappe.database.get_db(
			host=conf.db_host,
			port=conf.db_port,
			user=conf.db_user or conf.db_name,
			password=conf.db_password,
			cur_db_name=conf.db_name,
		)
		try:
			other.sql(
				"insert into tabSessions (sid, user, sessiondata, lastupdate, status) values (%s, %s, %s, %s, %s)",
				(sid, "Administrator", "{}", frappe.utils.now(), "Active"),
			)
			other.commit()
		finally:
			other.close()
		self.addCleanup(frappe.set_user, "Administrator")
		self.addCleanup(frappe.db.commit)
		self.addCleanup(frappe.db.sql, "delete from tabSessions where sid=%s", sid)
		with patch.dict(frappe.conf, {"developer_mode": 1, "allow_tests": 1}):
			out = ui_test_helpers.clear_all_test_sessions()
		self.assertEqual(out["remaining"], 0, out)
		frappe.db.commit()  # read the table as it is now, not through this test's old snapshot
		self.assertFalse(frappe.db.sql("select sid from tabSessions where sid=%s", sid))

	def test_confirmation_probes_run_test_guard_before_confirmation(self):
		probes = (
			ui_test_helpers.confirm_probe,
			ui_test_helpers.confirm_probe_passkey_only,
			ui_test_helpers.confirm_probe_failing,
		)
		with self._outside_test_mode(developer_mode=1, allow_tests=0):
			for probe in probes:
				with self.subTest(probe=probe.__name__):
					with self.assertRaisesRegex(
						frappe.ValidationError, "both developer_mode and allow_tests"
					):
						probe(token="guard-first")

	@contextmanager
	def _outside_test_mode(self, *, developer_mode: int, allow_tests: int):
		with (
			enforce_only_for(),
			patch.dict(frappe.conf, {"developer_mode": developer_mode, "allow_tests": allow_tests}),
		):
			yield
