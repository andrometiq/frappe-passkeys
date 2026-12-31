# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""First-factor passwordless login round-trip on the live bench: register a
discoverable UV credential → begin_login
(discoverable, no identifier) → verify_login mints a session for the resolved
user; the binder cookie is set-iff-absent with a sliding refresh and closes
login-CSRF; the UV outcome policy gates passwordless vs uv-setup; the sign
counter advances; the rate-limit path fires; the guest translations endpoint
serves app strings."""

from unittest.mock import patch

import frappe
import redis
from frappe.auth import CookieManager, get_login_attempt_tracker
from frappe.utils import set_request
from werkzeug.wrappers import Response

from passkeys import ceremony, passkey, session, state
from passkeys.api import registration
from passkeys.errors import (
	CeremonyExpired,
	ImpersonatedSessionRefused,
	UnknownCredential,
	UVSetupRequired,
)
from passkeys.shims import guest_translations
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	REQUEST_HOST_URL_CONF,
	SPOOFED_BASE_URL,
	SPOOFED_HOST,
	SPOOFED_HOST_HEADERS,
	IntegrationTestCase,
	WebAuthnAssertMixin,
	arrange_clean_login_policy,
	arrange_settings,
)
from passkeys.tests.factories import make_too_deep_mapping, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url, b64url_decode

RP_ID = "example.com"
ORIGIN = "https://example.com"
PWD = "Secret_passw0rd_9x!"


class LoginCeremonyTest(WebAuthnAssertMixin, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		# The translation tests set the request language; keep it from leaking into later tests.
		self.addCleanup(setattr, frappe.local, "lang", getattr(frappe.local, "lang", None))
		# A leaked global disable_user_pass_login=1 would trip the last-credential guard
		# on the arrangement deletes/disables below (test order varies by Frappe branch).
		arrange_clean_login_policy(self)
		arrange_settings(
			self,
			passkey_rp_id=RP_ID,
			passkey_origins=ORIGIN,
			login_with_passkey=1,
			passkey_as_second_factor=0,
			passkey_sign_count_hard_fail=0,
		)
		self._ip = frappe.generate_hash(length=12)  # per-test rate-limit bucket

	def tearDown(self):
		# Session creation commits these fixtures before the class-end rollback.
		super().tearDown()
		sign_in("Administrator")
		frappe.db.sql("delete from `tabWebAuthn Credential` where user like 'passkey-test-%%'")
		frappe.db.sql("delete from `tabWebAuthn User Handle` where user like 'passkey-test-%%'")
		for user in frappe.get_all("User", filters={"email": ["like", "passkey-test-%"]}, pluck="name"):
			delete_fixture("User", user, force=1, ignore_permissions=True, delete_permanently=True)

	# -- fixtures -----------------------------------------------------------

	def _user(self) -> str:
		return make_user(self, password=PWD)

	def _enroll(self, user, seed="primary", uv=True):
		"""Register a discoverable credential through the real registration
		ceremony, then return (SoftAuthenticator, stored_handle_b64). The seed is
		made per-test-unique: ``login_as`` commits mid-test, so a deterministic
		credential id would leak across tests/modules and trip the global unique
		index (`credential_id_sha256`)."""
		sign_in(user)
		state.set_sudo_window(frappe.session.sid, {"user": user, "seeded_by": "password"}, ttl=600)
		self._request("/api/method/passkeys.api.registration.begin_registration")
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed=f"{seed}-{self._ip}")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id=RP_ID,
			origin=ORIGIN,
			uv=uv,
			credprops_rk=True,
		)
		registration.verify_registration(begun["state_id"], credential)
		handle = frappe.db.get_value("WebAuthn User Handle", {"user": user}, "handle")
		# drive the assertion's userHandle from the SERVER-stored handle bytes
		auth.user_handle = b64url_decode(handle)
		frappe.set_user("Guest")
		return auth, handle

	# -- request harness (binder cookie + rate-limit isolation) -------------

	def _request(self, path, binder=None, headers=(), base_url=None):
		cookie = [("Cookie", f"{state.BINDER_COOKIE}={binder}")] if binder else []
		set_request(method="POST", path=path, headers=[*headers, *cookie] or None, base_url=base_url)
		frappe.local.cookie_manager = CookieManager()
		frappe.local.request_ip = self._ip
		frappe.local.form_dict = frappe._dict()

	def _begin(self, binder=None, headers=(), base_url=None):
		self._request(
			"/api/method/passkeys.passkey.begin_login", binder=binder, headers=headers, base_url=base_url
		)
		result = passkey.begin_login()
		set_binder = frappe.local.cookie_manager.cookies.get(state.BINDER_COOKIE)
		return result, (set_binder["value"] if set_binder else None)

	def _verify(self, state_id, credential, binder, headers=(), base_url=None):
		self._request(
			"/api/method/passkeys.passkey.verify_login", binder=binder, headers=headers, base_url=base_url
		)
		return passkey.verify_login(state_id, credential)

	# ======================================================================
	# full passwordless round-trip
	# ======================================================================

	def test_full_passwordless_round_trip_mints_session(self):
		user = self._user()
		auth, _handle = self._enroll(user)

		begun, binder = self._begin()
		self.assertTrue(begun["enabled"])
		self.assertTrue(begun["modes"]["first_factor"])
		self.assertIn("state_id", begun)
		self.assertEqual(begun["options"]["allowCredentials"], [])  # discoverable-only
		self.assertEqual(begun["options"]["userVerification"], "required")  # what verify_login enforces
		self.assertTrue(binder)

		credential = self._assert(auth, begun["options"], sign_count=5)
		self._verify(begun["state_id"], credential, binder)

		# session minted for the RESOLVED user (username-less login worked)
		self.assertEqual(frappe.session.user, user)
		# the CORE login envelope rode through: message is core's own copy
		# ("Logged In" for system users, "No App" for website users) and the
		# redirect target is the returned home_page — never a hardcoded /app|/desk
		self.assertIn(frappe.local.response.get("message"), ("Logged In", "No App"))
		self.assertTrue(frappe.local.response.get("home_page"))
		# sign counter advanced + last-used stamped
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), 5)

	def test_only_an_ip_address_is_stored_as_the_last_use_address(self):
		"""Core takes the first X-Forwarded-For entry as sent. A port a gateway adds is dropped; a value
		that isn't an IP address (markup, an IPv6 scope id, more than the field's 140 characters) is
		stored as nothing."""
		user = self._user()
		auth, _handle = self._enroll(user)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		for sign_count, address, stored in (
			(5, "<img src=x onerror=alert(1)>", None),
			(6, "fe80::1%<img src=x onerror=alert(1)>", None),  # ipaddress parses it, scope id kept
			(7, "2001:db8::7", "2001:db8::7"),
			(8, "203.0.113.8:443", "203.0.113.8"),
			(9, "[2001:db8::9]:443", "2001:db8::9"),
			(10, "<img src=x>:443", None),
		):
			with self.subTest(address=address):
				self._ip = address
				frappe.set_user("Guest")
				begun, binder = self._begin()
				self._verify(
					begun["state_id"], self._assert(auth, begun["options"], sign_count=sign_count), binder
				)
				self.assertEqual(frappe.session.user, user)
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "last_used_ip"), stored)
		# Over the field's length: checked on the app's own write. Restored at once, before any
		# Activity Log row reads it.
		with patch.object(frappe.local, "request_ip", "203.0.113.9" + "x" * 140):
			ceremony.advance_credential(name, frappe._dict(new_sign_count=11, backup_state=False))
		self.assertIsNone(frappe.db.get_value("WebAuthn Credential", name, "last_used_ip"))

	def test_passkey_only_user_passwordless_round_trip_seeds_passkey_window(self):
		"""C1 regression: verify_login's SESSION leg sets
		``frappe.local.flags.passkey_login`` itself — driven through the
		REAL begin→verify path with the real on_login hook firing, no manual flag.
		Without the flag a ``passkey_only_login=1`` user trips their own veto
		(total lockout from their only login method) and every passwordless
		session seeds an "external" sudo window instead of "passkey"."""
		user = self._user()
		auth, _handle = self._enroll(user)
		frappe.db.set_value(
			"WebAuthn User Handle", {"user": user}, "passkey_only_login", 1, update_modified=False
		)
		# a flag leaked by an earlier test would false-pass this regression
		frappe.local.flags.pop("passkey_login", None)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], sign_count=5)
		self._verify(begun["state_id"], credential, binder)

		# the veto let the passkey leg through; the session minted for that user
		self.assertEqual(frappe.session.user, user)
		# ...and seed_sudo_window classified it as a full "passkey" window
		window = state.get_sudo_window(frappe.session.sid)
		self.assertEqual((window or {}).get("seeded_by"), "passkey")

	def test_begin_login_mode_off_is_pure_config_no_state(self):
		arrange_settings(self, login_with_passkey=0)
		begun, binder = self._begin()
		self.assertFalse(begun["enabled"])
		self.assertNotIn("state_id", begun)
		self.assertIsNone(binder)  # no cookie minted when mode off

	# ======================================================================
	# binder cookie — set-if-absent, sliding refresh, fail closed
	# ======================================================================

	def test_binder_set_if_absent_and_sliding_refresh(self):
		# first begin mints a binder; a second begin carrying it re-sends the
		# SAME value (set-iff-absent, not rotation) with a fresh Max-Age
		_b1, binder1 = self._begin()
		self.assertTrue(binder1)
		_b2, binder2 = self._begin(binder=binder1)
		self.assertEqual(binder1, binder2)
		self.assertEqual(
			frappe.local.cookie_manager.cookies[state.BINDER_COOKIE]["max_age"], state.BINDER_MAX_AGE
		)
		opts = frappe.local.cookie_manager.cookies[state.BINDER_COOKIE]
		self.assertTrue(opts["secure"])
		response = Response()
		frappe.local.cookie_manager.flush_cookies(response)
		header = next(
			value for value in response.headers.getlist("Set-Cookie") if state.BINDER_COOKIE in value
		)
		self.assertIn("Secure", header)
		self.assertIn("Path=/", header)
		self.assertNotIn("Domain=", header)

	def test_binder_max_age_covers_full_second_factor_rearm_chain(self):
		_begun, binder = self._begin()
		final_state_start = (state.SECOND_FACTOR_MAX_ATTEMPTS - 1) * state.CEREMONY_TTL
		self.assertGreaterEqual(state.BINDER_MAX_AGE - final_state_start, state.CEREMONY_TTL)

		self._request("/api/method/passkeys.passkey.verify_second_factor", binder=binder)
		self.assertTrue(state.binder_matches(state.binder_hash(binder)))

	def test_absent_binder_fails_closed(self):
		user = self._user()
		auth, _ = self._enroll(user)
		begun, _binder = self._begin()
		credential = self._assert(auth, begun["options"])
		# verify with NO binder cookie on the request
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], credential, binder=None)

	def test_mismatched_binder_fails_closed(self):
		user = self._user()
		auth, _ = self._enroll(user)
		begun, _binder = self._begin()
		credential = self._assert(auth, begun["options"])
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], credential, binder=frappe.generate_hash())

	def test_login_csrf_attacker_ceremony_cannot_log_victim_in(self):
		"""The login-CSRF regression: an attacker who begins AND signs their own
		ceremony cannot complete it inside a victim's browser — the victim's
		request carries no (or a different) binder cookie. The attacker cannot
		set/read this HttpOnly cookie cross-site. Positive control: the same
		signed assertion + state succeeds WITH the binder, proving the binder is
		the sole closing control."""
		user = self._user()
		auth, _ = self._enroll(user)

		# attacker begins + signs their own real, valid ceremony
		begun, attacker_binder = self._begin()
		signed = self._assert(auth, begun["options"], sign_count=9)

		# carried into a victim browser (no attacker binder cookie) → refused
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], signed, binder=None)

		# positive control: identical assertion completes only WITH the binder.
		# (re-begin because the victim attempt consumed the single-use state)
		begun2, binder2 = self._begin(binder=attacker_binder)
		signed2 = self._assert(auth, begun2["options"], sign_count=10)
		self._verify(begun2["state_id"], signed2, binder=binder2)
		self.assertEqual(frappe.session.user, user)

	def test_uv_setup_completion_requires_the_binder_bound_at_begin(self):
		"""Login-CSRF defence on the uv-setup step: an attacker's own setup record and
		correct password cannot finish the sign-in in a browser that didn't begin it."""
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		begun, binder = self._begin()
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True), binder)
		setup_id = frappe.local.response["setup_id"]
		for wrong in (None, frappe.generate_hash()):
			with self.subTest(binder=wrong):
				frappe.cache.delete_keys("rl:")
				self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=wrong)
				with self.assertRaisesRegex(frappe.AuthenticationError, "could not be verified"):
					passkey.complete_uv_setup(setup_id, PWD)
				self.assertEqual(frappe.session.user, "Guest")
		# the binder was the only reason: the same setup completes with it
		frappe.cache.delete_keys("rl:")
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, user)

	# ======================================================================
	# discoverable user resolution
	# ======================================================================

	def test_resolves_correct_user_from_credential(self):
		alice = self._user()
		auth_a, _ = self._enroll(alice, seed="alice")
		bob = self._user()
		self._enroll(bob, seed="bob")  # a second enrolled user in the table

		begun, binder = self._begin()
		credential = self._assert(auth_a, begun["options"])
		self._verify(begun["state_id"], credential, binder)
		self.assertEqual(frappe.session.user, alice)  # not bob

	def test_unknown_credential_typed_error(self):
		# an assertion from an authenticator that was never registered
		auth = SoftAuthenticator(seed="never-registered")
		auth.user_handle = b"\x01" * 16
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"])
		with self.assertRaises(UnknownCredential):
			self._verify(begun["state_id"], credential, binder)

	# ======================================================================
	# UV outcomes + uv-setup step-up
	# ======================================================================

	def test_uv_initialized_credential_gets_session(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=True)
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True)
		self._verify(begun["state_id"], credential, binder)
		self.assertEqual(frappe.session.user, user)

	def test_no_uv_assertion_is_rejected(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=True)
		begun, binder = self._begin()
		# a UV-less assertion never yields a passwordless session
		credential = self._assert(auth, begun["options"], uv=False)
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], credential, binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_uv_setup_step_up_flips_then_passwordless_works(self):
		user = self._user()
		# a conditional-create-style credential is born uv_initialized=0
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)

		# a UV=1 assertion against it yields UVSetupRequired + a setup_id
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=3)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self.assertTrue(setup_id)

		# the one-time password step-up flips uv_initialized and mints a session
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, user)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 1)

		# subsequent logins are purely passwordless
		frappe.set_user("Guest")
		begun2, binder2 = self._begin()
		credential2 = self._assert(auth, begun2["options"], uv=True, sign_count=4)
		self._verify(begun2["state_id"], credential2, binder2)
		self.assertEqual(frappe.session.user, user)

	def test_complete_uv_setup_wrong_password_can_retry_same_setup(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self.addCleanup(state.clear_password_failures, user)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.complete_uv_setup(setup_id, "wrong-password")
		self.assertEqual(
			state.get_counter(state.PASSWORD_FAILURE_PREFIX + user),
			1,
		)

		# A typo does not burn the verified passkey assertion. The password throttle
		# still caps guesses, and the first correct completion atomically consumes it.
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 0)
		self.assertEqual(frappe.session.user, user)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", {"user": user}, "uv_initialized"), 1)

	# ======================================================================
	# single-use + rate limit
	# ======================================================================

	def test_state_is_single_use(self):
		user = self._user()
		auth, _ = self._enroll(user)
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"])
		self._verify(begun["state_id"], credential, binder)
		frappe.set_user("Guest")
		# a replay of the consumed state fails closed
		with self.assertRaises(CeremonyExpired):
			self._verify(begun["state_id"], credential, binder)

	def test_completed_uv_setup_cannot_be_replayed(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		begun, binder = self._begin()
		# counter 0 → 0 passes the replay check, so only the single-use setup record refuses
		credential = self._assert(auth, begun["options"], uv=True, sign_count=0)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, user)

		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(CeremonyExpired):
			passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, "Guest")

	def test_disabled_credential_cannot_sign_in(self):
		user = self._user()
		auth, _ = self._enroll(user)
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "enabled", 0, update_modified=False)
		begun, binder = self._begin()
		with self.assertRaisesRegex(frappe.AuthenticationError, "could not be verified"):
			self._verify(begun["state_id"], self._assert(auth, begun["options"]), binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_state_minted_for_another_ceremony_cannot_sign_in(self):
		"""A complete, correctly bound record of another type, signed over its own challenge,
		is still refused: verify_login consumes only ``login`` ceremonies. Counter 0 keeps
		each case clear of the replay check."""
		user = self._user()
		auth, _ = self._enroll(user)
		for ceremony_type in ("second_factor", "confirm", "register"):
			with self.subTest(ceremony_type=ceremony_type):
				begun, binder = self._begin()
				record = state.consume_ceremony(begun["state_id"])
				state_id = state.store_ceremony({**record, "type": ceremony_type, "user": user})
				credential = self._assert(auth, begun["options"], sign_count=0)
				with self.assertRaises(CeremonyExpired):
					self._verify(state_id, credential, binder)
				self.assertEqual(frappe.session.user, "Guest")

	def test_begin_login_rate_limited(self):
		# begin_login is 30/min/IP; the 31st on one IP is refused
		with self.assertRaises(frappe.RateLimitExceededError):
			for _ in range(31):
				self._begin()

	# ======================================================================
	# guest translations endpoint
	# ======================================================================

	def _translation_fixture(self, language, translated, *, source="Sign in with a passkey", context=None):
		row = {"doctype": "Translation", "language": language, "source_text": source}
		if context:
			row["context"] = context
		name = frappe.get_doc({**row, "translated_text": translated}).insert(ignore_permissions=True).name
		self.addCleanup(
			delete_fixture, "Translation", name, force=1, ignore_permissions=True, delete_permanently=True
		)
		return source

	def test_translations_endpoint_serves_app_strings_for_guest(self):
		source = self._translation_fixture("de", "TEST-ONLY passkey sign-in")
		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.get_app_translations")
		frappe.local.lang = "de"
		catalog = passkey.get_app_translations()
		self.assertEqual(catalog.get(source), "TEST-ONLY passkey sign-in")

	def test_translations_endpoint_serves_only_this_apps_strings(self):
		source = self._translation_fixture("de", "TEST-ONLY passkey sign-in")
		tenant_source = "TEST-ONLY tenant term " + frappe.generate_hash(length=8)
		self._translation_fixture("de", "TEST-ONLY tenant translation", source=tenant_source)
		self._translation_fixture("de", "TEST-ONLY context translation", context="TEST-ONLY")
		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.get_app_translations")
		frappe.local.lang = "de"
		catalog = passkey.get_app_translations()
		self.assertEqual(catalog.get(source), "TEST-ONLY passkey sign-in")
		self.assertNotIn(tenant_source, catalog)
		self.assertNotIn(f"{source}:TEST-ONLY", catalog)

	def test_own_strings_are_the_template_strings(self):
		own = guest_translations.get_own_strings()
		self.assertIn("Sign in with a passkey", own)
		self.assertNotIn("", own)

	def test_translations_endpoint_omits_fixture_for_another_language(self):
		source = self._translation_fixture("de", "TEST-ONLY passkey sign-in")
		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.get_app_translations")
		frappe.local.lang = "es"
		catalog = passkey.get_app_translations()
		self.assertNotEqual(catalog.get(source), "TEST-ONLY passkey sign-in")

	def test_translations_responses_are_not_cacheable(self):
		from werkzeug.datastructures import Headers

		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.get_app_translations")
		frappe.local.response_headers = Headers()
		passkey.get_app_translations()
		self.assertEqual(frappe.local.response_headers.get("Cache-Control"), "private, no-store")

	def test_translations_follow_each_request_language(self):
		de_source = self._translation_fixture("de", "TEST-ONLY de passkey")
		es_source = self._translation_fixture("es", "TEST-ONLY es passkey")
		self.assertEqual(de_source, es_source)
		frappe.set_user("Guest")
		self._request("/api/method/passkeys.passkey.get_app_translations")
		with patch(
			"frappe.translate.get_translations_from_apps",
			side_effect=lambda lang, apps: {"catalog_language": lang, "apps": ",".join(apps)},
		) as get_translations:
			frappe.local.lang = "de"
			german = passkey.get_app_translations()
			frappe.local.lang = "es"
			spanish = passkey.get_app_translations()
		self.assertEqual(german["catalog_language"], "de")
		self.assertEqual(german["apps"], "passkeys")
		self.assertEqual(german[de_source], "TEST-ONLY de passkey")
		self.assertNotIn("TEST-ONLY es passkey", german.values())
		self.assertEqual(spanish["catalog_language"], "es")
		self.assertEqual(spanish[es_source], "TEST-ONLY es passkey")
		self.assertEqual(get_translations.call_count, 2)

	def test_translations_endpoint_is_rate_limited(self):
		"""The guest translations endpoint carries frappe's @rate_limit, like its sibling
		guest endpoints."""
		frappe.set_user("Guest")
		with self.assertRaises(frappe.RateLimitExceededError):
			for _ in range(31):
				self._request("/api/method/passkeys.passkey.get_app_translations")
				passkey.get_app_translations()

	# ======================================================================
	# security regression rows on the first-factor surface
	# ======================================================================

	def test_splice_register_state_cannot_verify_a_login(self):
		"""A register-type ceremony fed to verify_login is rejected before any
		assertion is looked at (type-scoped records)."""
		state_id = state.store_ceremony(
			{
				"v": 1,
				"type": "register",
				"user": "x",
				"challenge_b64": "YQ",
				"rp_id": RP_ID,
				"origins": [ORIGIN],
			}
		)
		self._request("/api/method/passkeys.passkey.verify_login")
		with self.assertRaises(CeremonyExpired):
			passkey.verify_login(
				state_id,
				{"id": "z", "response": {"clientDataJSON": b64url(b"{}"), "userHandle": "h"}},
			)

	def test_malformed_credential_envelope_is_rejected_before_consume(self):
		user = self._user()
		auth, _handle = self._enroll(user)
		begun, binder = self._begin()
		good = self._assert(auth, begun["options"], sign_count=4)
		cases = (
			("non-dict response", {"response": 1}),
			("null client data", {"response": {"clientDataJSON": b64url(b"null")}}),
			("list client data", {"response": {"clientDataJSON": b64url(b"[]")}}),
			("scalar client data", {"response": {"clientDataJSON": b64url(b"1")}}),
		)
		for label, malformed in cases:
			with self.subTest(label=label):
				with self.assertRaises(frappe.AuthenticationError) as ctx:
					self._verify(begun["state_id"], malformed, binder)
				self.assertEqual(str(ctx.exception), "Passkey could not be verified.")

		self._verify(begun["state_id"], good, binder)
		self.assertEqual(frappe.session.user, user)

	def test_an_assertion_nested_too_deeply_to_encode_fails_like_one_that_fails_to_verify(self):
		"""Both are refused with the uniform message once the state is consumed: the state is
		spent, so even a good assertion on it then expires."""
		outcomes = {}
		for label in ("bad signature", "member nested too deeply to encode"):
			with self.subTest(label=label):
				user = self._user()
				auth, _handle = self._enroll(user, seed=label)
				begun, binder = self._begin()
				credential = self._assert(auth, begun["options"], sign_count=3)
				if label == "bad signature":
					credential["response"]["signature"] = b64url(bytes(64))
				else:
					credential["x"] = make_too_deep_mapping()
				with self.assertRaises(frappe.AuthenticationError) as ctx:
					self._verify(begun["state_id"], credential, binder)
				good = self._assert(auth, begun["options"], sign_count=4)
				with self.assertRaises(CeremonyExpired):
					self._verify(begun["state_id"], good, binder)
				outcomes[label] = (type(ctx.exception), str(ctx.exception))
		self.assertEqual(
			set(outcomes.values()), {(frappe.AuthenticationError, "Passkey could not be verified.")}
		)

	def test_first_factor_cross_user_substitution_is_uniform_failure(self):
		"""StrongKey class: user B's valid assertion carrying user A's
		userHandle must fail uniformly — a credential must belong to the account its
		handle resolves to (both halves)."""
		user_a = self._user()
		self._enroll(user_a, seed="xuserA")
		handle_a = frappe.db.get_value("WebAuthn User Handle", {"user": user_a}, "handle")
		user_b = self._user()
		auth_b, _ = self._enroll(user_b, seed="xuserB")

		begun, binder = self._begin()
		credential = self._assert(auth_b, begun["options"])  # B's own valid assertion
		credential["response"]["userHandle"] = handle_a  # ...but claiming to be A
		self._request("/api/method/passkeys.passkey.verify_login", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.verify_login(begun["state_id"], credential)

	def test_non_string_user_handle_is_refused_before_any_lookup(self):
		"""A client-supplied list or dict userHandle would read as a query operator
		(``["like", "%"]`` matches any handle); it is an unknown credential, never a match."""
		from passkeys import ceremony

		user = self._user()
		auth, _handle = self._enroll(user)
		for user_handle in (["like", "%"], {"handle": "x"}):
			with self.subTest(user_handle=user_handle):
				self.assertIsNone(ceremony.get_handle_user(user_handle))
				begun, binder = self._begin()
				credential = self._assert(auth, begun["options"])
				credential["response"]["userHandle"] = user_handle
				with self.assertRaises(UnknownCredential):
					self._verify(begun["state_id"], credential, binder)
				self.assertEqual(frappe.session.user, "Guest")

	def test_first_factor_engine_failure_classes_collapse_to_uniform_wire_type(self):
		from passkeys import engine

		user = self._user()
		auth, _handle = self._enroll(user)
		failure_classes = (
			engine.InvalidClientData,
			engine.AuthenticationVerificationFailed,
			engine.BackupFlagViolation,
			engine.SignCounterViolation,
		)
		with patch("passkeys.passkey._track_verify_failure") as track_verify_failure:
			for failure_class in failure_classes:
				with self.subTest(failure_class=failure_class.__name__):
					begun, binder = self._begin()
					credential = self._assert(auth, begun["options"])
					with (
						patch(
							"passkeys.engine.verify_authentication",
							side_effect=failure_class("private verification cause"),
						),
						self.assertRaises(frappe.AuthenticationError) as rejected,
					):
						self._verify(begun["state_id"], credential, binder)
					self.assertIs(type(rejected.exception), frappe.AuthenticationError)
					self.assertEqual(str(rejected.exception), "Passkey could not be verified.")
					self.assertIsInstance(rejected.exception.__cause__, failure_class)
		track_verify_failure.assert_not_called()

	def test_a_host_mismatch_is_refused_and_logged_to_the_file_log_not_error_log(self):
		"""A guest can repeat a begin with any Origin, so the refusal writes no Error Log row: one
		warning line in logs/passkeys.log, with the origin cut to 200 characters, and the typed error."""
		# reset the request after us so the foreign Origin never leaks into a later test or module
		self.addCleanup(set_request, method="POST", path="/api/method/passkeys.passkey.begin_login")
		origin = "https://evil.example.net/" + "x" * 500
		self._request("/api/method/passkeys.passkey.begin_login", headers=[("Origin", origin)])
		logger = frappe.logger("passkeys")
		with (
			patch.object(frappe, "log_error") as log_error,
			patch.object(logger, "warning") as warning,
			self.assertRaises(frappe.AuthenticationError) as refused,
		):
			passkey.begin_login()
		self.assertEqual(str(refused.exception), "Passkeys aren't set up for this site.")
		log_error.assert_not_called()
		warning.assert_called_once()
		line = warning.call_args.args[0]
		self.assertIn("https://evil.example.net/", line)
		self.assertNotIn("x" * 200, line)

	def test_spoofed_host_headers_never_widen_the_accepted_origins_or_rp_id(self):
		"""RP ID and origins come from pinned settings only, never from the request: an
		assertion made on a sibling subdomain, or for another RP ID, is refused even when
		Host and X-Forwarded-Host name it, or the request's Origin names that subdomain.
		The blank-RP-ID rows pin the host_name fallback."""
		self.addCleanup(set_request, method="POST", path="/")
		user = self._user()
		auth, _handle = self._enroll(user)
		origin_headers = (*SPOOFED_HOST_HEADERS, ("Origin", SPOOFED_BASE_URL))
		for rp_setting, host_name in ((RP_ID, ""), ("", ORIGIN)):
			arrange_settings(self, passkey_rp_id=rp_setting)
			for rp_id, origin in ((RP_ID, f"https://{SPOOFED_HOST}"), (SPOOFED_HOST, ORIGIN)):
				with (
					self.subTest(rp_setting=rp_setting, rp_id=rp_id, origin=origin),
					patch.dict(frappe.conf, {**REQUEST_HOST_URL_CONF, "host_name": host_name}),
				):
					frappe.cache.delete_keys("rl:")
					frappe.set_user("Guest")
					begun, binder = self._begin(headers=SPOOFED_HOST_HEADERS, base_url=SPOOFED_BASE_URL)
					self.assertEqual(begun.get("options", {}).get("rpId"), RP_ID)
					credential = auth.assertion(
						challenge_b64=begun["options"]["challenge"], rp_id=rp_id, origin=origin
					)
					with self.assertRaisesRegex(frappe.AuthenticationError, "could not be verified"):
						self._verify(
							begun["state_id"],
							credential,
							binder,
							headers=SPOOFED_HOST_HEADERS,
							base_url=SPOOFED_BASE_URL,
						)
					self.assertEqual(frappe.session.user, "Guest")
			with (
				self.subTest(rp_setting=rp_setting, origin_header=SPOOFED_BASE_URL),
				patch.dict(frappe.conf, {**REQUEST_HOST_URL_CONF, "host_name": host_name}),
			):
				frappe.cache.delete_keys("rl:")
				frappe.set_user("Guest")
				# begin's request-host check refuses it; a resolver that trusted it would pass both legs
				with self.assertRaises(frappe.AuthenticationError):
					begun, binder = self._begin(headers=origin_headers, base_url=SPOOFED_BASE_URL)
					credential = auth.assertion(
						challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=SPOOFED_BASE_URL
					)
					self._verify(
						begun["state_id"],
						credential,
						binder,
						headers=origin_headers,
						base_url=SPOOFED_BASE_URL,
					)
				self.assertEqual(frappe.session.user, "Guest")

	def test_lower_sign_count_is_flagged_or_refused_by_setting_and_a_replay_is_refused(self):
		"""Hard-fail on Sign Count Regression at passwordless sign-in: off, a lower counter
		signs in, flags the passkey and emails its owner; on, it is refused. An equal non-zero
		counter is always refused, and the stored counter never moves down."""
		user = self._user()
		auth, _handle = self._enroll(user)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		cases = (
			(0, 100, 5, True),  # default: a lower counter proceeds, flagged, owner emailed
			(1, 100, 5, False),  # hard-fail: refused, nothing flagged or emailed
			(0, 7, 7, False),  # an equal non-zero counter: refused whatever the setting
		)
		for hard_fail, stored, asserted, proceeds in cases:
			with self.subTest(hard_fail=hard_fail, stored=stored, asserted=asserted):
				frappe.cache.delete_keys("rl:")
				frappe.set_user("Guest")
				arrange_settings(self, passkey_sign_count_hard_fail=hard_fail)
				frappe.db.set_value(
					"WebAuthn Credential", name, {"sign_count": stored, "flagged": 0}, update_modified=False
				)
				begun, binder = self._begin()
				credential = self._assert(auth, begun["options"], sign_count=asserted)
				with patch("passkeys.notifications.notify_credential_flagged") as notify:
					if proceeds:
						self._verify(begun["state_id"], credential, binder)
					else:
						with self.assertRaisesRegex(frappe.AuthenticationError, "could not be verified"):
							self._verify(begun["state_id"], credential, binder)
				self.assertEqual(frappe.session.user, user if proceeds else "Guest")
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), stored)
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "flagged"), int(proceeds))
				self.assertEqual(notify.called, proceeds)

	# ======================================================================
	# uv-setup completion hardening: enabled recheck, flag carry, upward-only
	# ======================================================================

	def test_complete_uv_setup_refuses_disabled_user(self):
		"""C4: the uv-setup record outlives the assertion by up to 180 s; a user
		disabled in that window is refused at complete_uv_setup — no session, and the
		uv_initialized flip never happens (mirrors verify_login step 10)."""
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		frappe.db.set_value("User", user, "enabled", 0)  # admin disable mid-window
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)
		frappe.db.set_value("User", user, "enabled", 1)  # let the committing sweep delete it

	def test_complete_uv_setup_refuses_disabled_credential(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		frappe.db.set_value("WebAuthn Credential", name, "enabled", 0, update_modified=False)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)

	def test_complete_uv_setup_refuses_deleted_credential(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		frappe.delete_doc("WebAuthn Credential", name, ignore_permissions=True)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, "Guest")

	def test_uv_setup_leg_regressed_count_flags_credential(self):
		"""SEC-2: the uv-setup login leg is the SOLE advance for its assertion — a
		sign-count regression on that first UV=1 login must still flag the credential
		AND fire the owner notification after complete_uv_setup (default soft policy)."""
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		# raise the stored counter so the assertion (sign_count=5) regresses
		frappe.db.set_value("WebAuthn Credential", name, "sign_count", 100, update_modified=False)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		with patch("passkeys.notifications.notify_credential_flagged") as mock_notify:
			self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
			passkey.complete_uv_setup(setup_id, PWD)

		self.assertEqual(frappe.session.user, user)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "flagged"), 1)
		self.assertEqual(
			frappe.db.get_value("WebAuthn Credential", name, "flagged_reason"), "sign_count_regression"
		)
		self.assertTrue(mock_notify.called)

	def test_complete_uv_setup_does_not_lower_concurrent_counter(self):
		"""SEC-3: complete_uv_setup writes the STASHED sign_count; a concurrent advance
		that raised the stored counter past the stash must NOT be regressed by the
		late write — the write is upward-only (policy.sign_count_to_store)."""
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)  # stash N1=5
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		# a concurrent 2FA/confirm advance raises the stored counter to N2 > N1
		frappe.db.set_value("WebAuthn Credential", name, "sign_count", 50, update_modified=False)

		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)

		self.assertEqual(frappe.session.user, user)
		# never regressed to the stashed 5 — the concurrent N2=50 is preserved
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), 50)

	def test_complete_uv_setup_rejects_same_counter_replay(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		# Another path already persisted this assertion's nonzero count.
		frappe.db.set_value("WebAuthn Credential", name, "sign_count", 5, update_modified=False)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)

	def test_complete_uv_setup_refuses_when_password_throttled(self):
		"""complete_uv_setup is a password oracle the app introduces (the
		core tracker is off by default), so it consults the per-user password-failure
		throttle BEFORE check_password. With the counter already at the limit the
		endpoint refuses THROTTLED — even with the CORRECT password: no session, no
		``uv_initialized`` flip, never a password-oracle read. (test_state pins the
		counter's climb; this pins the endpoint enforcement E2E.)"""
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.addCleanup(state.clear_password_failures, user)
		for _ in range(state.PASSWORD_FAILURE_LIMIT):
			state.claim_password_attempt(user)
		self.assertEqual(
			state.get_counter(state.PASSWORD_FAILURE_PREFIX + user),
			state.PASSWORD_FAILURE_LIMIT,
		)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaises(frappe.AuthenticationError) as ctx:
			passkey.complete_uv_setup(setup_id, PWD)  # the CORRECT password — still refused
		self.assertIn("Too many attempts", str(ctx.exception))
		self.assertEqual(frappe.session.user, "Guest")  # no session minted
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)

	def test_complete_uv_setup_mode_off_does_not_spend_a_password_attempt(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		self.addCleanup(state.clear_password_failures, user)
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self.addCleanup(state.consume_uv_setup, setup_id)

		arrange_settings(self, login_with_passkey=0)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaisesRegex(frappe.AuthenticationError, "Passkey could not be verified"):
			passkey.complete_uv_setup(setup_id, "wrong-password")
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 0)
		self.assertIsNotNone(state.get_uv_setup(setup_id))

	def test_complete_uv_setup_allows_limit_then_throttles_limit_plus_one(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		self.addCleanup(state.clear_password_failures, user)
		for _ in range(state.PASSWORD_FAILURE_LIMIT - 1):
			state.claim_password_attempt(user)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")

		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaisesRegex(frappe.AuthenticationError, "password didn't match"):
			passkey.complete_uv_setup(setup_id, "wrong-password")
		self.assertEqual(
			state.get_counter(state.PASSWORD_FAILURE_PREFIX + user),
			state.PASSWORD_FAILURE_LIMIT,
		)

		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		with self.assertRaisesRegex(frappe.AuthenticationError, "Too many attempts"):
			passkey.complete_uv_setup(setup_id, PWD)

	def test_complete_uv_setup_core_login_lock_precedes_password_check(self):
		user = self._user()
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self.addCleanup(state.consume_uv_setup, setup_id)

		messages = []
		with (
			patch(
				"frappe.auth.get_login_attempt_tracker",
				side_effect=frappe.SecurityException("locked"),
			) as tracker,
			patch("passkeys.state.claim_password_attempt") as claim_password_attempt,
			patch("passkeys.passkey._track_verify_failure") as track_verify_failure,
		):
			for password in (PWD, "wrong-password"):
				self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
				with self.assertRaises(frappe.AuthenticationError) as ctx:
					passkey.complete_uv_setup(setup_id, password)
				messages.append(str(ctx.exception))

			self.assertEqual(tracker.call_count, 2)
			claim_password_attempt.assert_not_called()
			track_verify_failure.assert_not_called()

		self.assertEqual(messages, ["Passkey could not be verified."] * 2)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)
		self.assertIsNotNone(state.get_uv_setup(setup_id))

	def _password_failures(self, user) -> int:
		return int(get_login_attempt_tracker(user, raise_locked_exception=False).login_failed_count or 0)

	def _reset_password_failures(self, user):
		# core's public reset (a property deleter before Frappe develop, a cache delete after)
		get_login_attempt_tracker(user, raise_locked_exception=False).add_success_attempt()

	def test_failed_passwordless_verifies_leave_core_password_failures_unchanged(self):
		user = self._user()
		auth, _ = self._enroll(user)
		self._reset_password_failures(user)

		for _n in range(3):
			begun, binder = self._begin()
			# correct id + userHandle (resolves the user) but signed over the WRONG
			# challenge → the crypto verify fails PAST resolution
			bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
			with self.assertRaises(frappe.AuthenticationError):
				self._verify(begun["state_id"], bad, binder)

		self.assertEqual(self._password_failures(user), 0)
		self.assertEqual(frappe.session.user, "Guest")  # no session leaked

	def test_core_password_lock_does_not_block_a_valid_passkey(self):
		user = self._user()
		auth, _ = self._enroll(user)
		self.addCleanup(self._reset_password_failures, user)
		# Engage core's real lock the way wrong passwords do: one failure past the limit.
		limit = frappe.get_doc("System Settings").allow_consecutive_login_attempts
		tracker = get_login_attempt_tracker(user, raise_locked_exception=False)
		for _n in range(limit + 1):
			tracker.add_failure_attempt()
		with self.assertRaises(frappe.SecurityException):
			get_login_attempt_tracker(user)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], sign_count=5)
		self._verify(begun["state_id"], credential, binder)
		self.assertEqual(frappe.session.user, user)
		with self.assertRaises(frappe.SecurityException):  # passwords stay locked
			get_login_attempt_tracker(user)

	def test_verified_passkey_leaves_core_password_failures_unchanged(self):
		user = self._user()
		auth, _ = self._enroll(user)
		self.addCleanup(self._reset_password_failures, user)
		tracker = get_login_attempt_tracker(user, raise_locked_exception=False)
		tracker.add_failure_attempt()
		tracker.add_failure_attempt()
		self.assertEqual(self._password_failures(user), 2)

		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], sign_count=5)
		self._verify(begun["state_id"], credential, binder)

		self.assertEqual(frappe.session.user, user)
		self.assertEqual(self._password_failures(user), 2)

	# ======================================================================
	# passkey_only user x uv-setup repair, no self-veto
	# ======================================================================

	def test_passkey_only_user_completes_uv_setup_without_self_veto(self):
		"""A ``passkey_only_login=1`` user whose credential is
		``uv_initialized=0`` completes the FULL uv-setup repair (verify_login →
		UVSetupRequired → complete_uv_setup with password) WITHOUT tripping their own
		on_login veto mid-repair. ``complete_uv_setup`` sets
		``frappe.local.flags.passkey_login`` before ``login_as``, so the REAL on_login
		hook exempts the minted session. Driven end-to-end through begin→verify→
		complete with the real hooks; no manual flag setting. (The negative — flag
		absent ⇒ the veto throws — is pinned in test_passkey_only_veto.py.)"""
		user = self._user()
		# a conditional-create-style credential is born uv_initialized=0
		auth, _ = self._enroll(user, uv=False)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)
		# the user opted into passkey-only sign-in — password/email-link/OAuth login
		# is now vetoed for them; only a passkey or the uv-setup repair gets in.
		frappe.db.set_value(
			"WebAuthn User Handle", {"user": user}, "passkey_only_login", 1, update_modified=False
		)
		frappe.local.flags.pop("passkey_login", None)  # a leaked flag would false-pass

		# verify_login on a UV=1 assertion against the UV=0 credential ⇒ UVSetupRequired
		# (raised BEFORE any session mint — the veto is not even reached here).
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], uv=True, sign_count=3)
		with self.assertRaises(UVSetupRequired):
			self._verify(begun["state_id"], credential, binder)
		setup_id = frappe.local.response.get("setup_id")
		self.assertTrue(setup_id)

		# complete_uv_setup mints the session for the passkey_only user through the
		# real login_as/post_login hooks WITHOUT the veto tripping (its own
		# passkey_login flag exempts it), and flips uv_initialized 0→1.
		frappe.local.flags.pop("passkey_login", None)
		self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
		passkey.complete_uv_setup(setup_id, PWD)
		self.assertEqual(frappe.session.user, user)  # veto did NOT trip mid-repair
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 1)
		# ...and seed_sudo_window classified the window as full "passkey", not "external"
		window = state.get_sudo_window(frappe.session.sid)
		self.assertEqual((window or {}).get("seeded_by"), "passkey")

	def test_passkey_only_user_real_core_password_login_is_vetoed(self):
		"""The veto BLOCK leg end-to-end through the REAL hook chain: a
		``passkey_only_login=1`` user attempting a genuine core username+password login
		is aborted by ``on_login_veto`` BEFORE any session exists. ``authenticate``
		verifies the CORRECT password (this is not a bad-password rejection), then the
		``login_as`` → ``post_login`` → ``run_trigger("on_login")`` chain — the SAME
		chain the passwordless / uv-setup exemption legs above ride — fires the veto,
		which throws because a real password login carries NO ``passkey_login`` flag.
		No session is minted. (The direct-call block battery is in
		test_passkey_only_veto.py; this pins it on the real login wire.)"""
		from frappe.auth import LoginManager

		user = self._user()
		self._enroll(user)  # the flagged user still holds a real passkey
		frappe.db.set_value(
			"WebAuthn User Handle", {"user": user}, "passkey_only_login", 1, update_modified=False
		)
		frappe.set_user("Guest")
		frappe.local.flags.pop("passkey_login", None)  # a real password login carries NO flag

		self._request("/api/method/passkeys.passkey.begin_login")  # non-login path → resume init
		login_manager = LoginManager()
		login_manager.authenticate(user=user, pwd=PWD)  # real core password check (correct pwd)
		with self.assertRaises(frappe.AuthenticationError):
			login_manager.login_as(user)  # login_as → post_login → on_login veto aborts
		self.assertNotEqual(frappe.session.user, user)  # no session minted for the flagged user

	def test_password_off_api_login_refuses_correct_password(self):
		self._assert_core_password_route_refused("/api/method/login")

	def test_password_off_cmd_login_refuses_correct_password(self):
		self._assert_core_password_route_refused("/", cmd="login")

	def _assert_core_password_route_refused(self, path, cmd=None):
		from frappe.auth import LoginManager
		from frappe.handler import handle as core_cmd_dispatch

		user = self._user()
		self._enroll(user)
		# Frappe develop dropped the legacy ``cmd=login`` route: core never runs a password
		# login there, so the property is "no session", with no veto left to raise.
		core_runs_login = cmd is None or self._core_routes_cmd_login(path, cmd)
		arrange_settings(self, doctype="System Settings", enable_two_factor_auth=0)
		for site_disabled in (0, 1):
			with self.subTest(site_disabled=site_disabled):
				frappe.db.set_value(
					"WebAuthn User Handle", {"user": user}, "passkey_only_login", 1 - site_disabled
				)
				arrange_settings(self, doctype="System Settings", disable_user_pass_login=site_disabled)
				frappe.set_user("Guest")
				frappe.local.flags.pop("passkey_login", None)
				self._request("/api/method/passkeys.passkey.begin_login")
				manager = LoginManager()
				manager.authenticate(user=user, pwd=PWD)
				self.assertEqual(manager.user, user)
				self._request(path)
				frappe.form_dict.update(usr=user, pwd=PWD, cmd=cmd)
				if core_runs_login:
					with self.assertRaises(frappe.AuthenticationError):
						LoginManager()
				else:
					self.assertNotEqual(LoginManager().user, user)
					core_cmd_dispatch()  # core's cmd dispatcher skips "login"
				self.assertNotEqual(frappe.session.user, user)

	def _core_routes_cmd_login(self, path, cmd):
		"""Whether this Frappe line's LoginManager runs a password login for ``cmd``."""
		from frappe.auth import LoginManager

		class _LoginRan(Exception):
			pass

		user = frappe.session.user
		self._request(path)
		frappe.form_dict.update(cmd=cmd)
		try:
			with patch.object(LoginManager, "login", side_effect=_LoginRan):
				LoginManager()
		except _LoginRan:
			return True
		finally:
			frappe.set_user(user)
		return False

	def test_core_impersonation_session_is_refused_by_passkey_writes(self):
		"""Core's own ``impersonate`` endpoint, not a hand-set flag, so the place
		``session.is_impersonated`` reads is pinned on every Frappe line."""
		from frappe.auth import LoginManager
		from frappe.core.doctype.user.user import impersonate
		from frappe.sessions import delete_session

		user = self._user()
		frappe.set_user("Guest")
		frappe.local.flags.pop("passkey_login", None)
		frappe.local.flags.pop("passkeys_password_login", None)
		self.addCleanup(setattr, frappe.local, "login_manager", getattr(frappe.local, "login_manager", None))
		self._request("/api/method/frappe.core.doctype.user.user.impersonate")
		frappe.local.login_manager = LoginManager()  # no sid cookie: resumes as Guest
		frappe.local.login_manager.login_as("Administrator")  # the impersonator's own session
		self.addCleanup(
			delete_session, frappe.session.sid, user="Administrator", reason="passkeys test cleanup"
		)
		impersonate(user, reason="passkeys impersonation test")
		self.addCleanup(delete_session, frappe.session.sid, user=user, reason="passkeys test cleanup")

		self.assertEqual(frappe.session.user, user)
		self.assertEqual(frappe.session.data.impersonated_by, "Administrator")
		# login_as seeded the window before core set impersonated_by: external, registration-only
		self.assertEqual(session.get_window(user)["seeded_by"], "external")
		with self.assertRaises(ImpersonatedSessionRefused):
			registration.begin_registration(flow="explicit")

	# ======================================================================
	# M-cmd — spoofed cmd=login at an app endpoint mints no session
	# ======================================================================

	def test_cmd_login_at_app_endpoint_mints_no_session_and_documents_core_trigger(self):
		"""M-cmd (T4): the app's endpoints take JSON bodies only and never
		accept or forward a ``cmd`` form field. A request carrying a spoofed
		``cmd=login&usr&pwd`` into an app endpoint path mints NO session via the app
		on any branch — the app has no ``cmd``-driven session-minting side door. We
		also DOCUMENT core's own v15/v16 behavior: ``session._is_core_password_login``
		treats ``cmd=login`` as the core-login signal, but that is only a post-session
		sudo-window CLASSIFIER, never an app authentication path — enforcement
		lives inside core's own ``login()`` gate, not in routing."""
		user = self._user()
		frappe.set_user("Guest")
		self.addCleanup(self._reset_cmd_signals)
		# a request to an APP endpoint path carrying the spoofed core-login fields
		self._request("/api/method/passkeys.passkey.begin_login")
		frappe.local.form_dict["cmd"] = "login"
		frappe.local.form_dict["usr"] = user
		frappe.local.form_dict["pwd"] = PWD

		# the app endpoint runs its own contract and ignores cmd/usr/pwd — NO session
		# is minted from the spoofed password fields (begin_login stays a guest call).
		passkey.begin_login()
		self.assertEqual(frappe.session.user, "Guest")

		# documents core's v15/v16 trigger: with cmd=login in the form the core-login
		# classifier fires True (the released-branch signal the app is aware of) — but
		# it only ever CLASSIFIES an already-minted session's window, never mints one.
		self.assertTrue(session._is_core_password_login())
		# ...and on the same app path WITHOUT cmd it is False (path is not
		# /api/method/login): the app never turns its own endpoint into a core login.
		frappe.local.form_dict.pop("cmd", None)
		self.assertFalse(session._is_core_password_login())

	def _reset_cmd_signals(self):
		form = getattr(frappe.local, "form_dict", None)
		if form is not None:
			for key in ("cmd", "usr", "pwd"):
				form.pop(key, None)

	# ======================================================================
	# resilience — begin_login fails loud when the state store is DOWN
	# ======================================================================

	def test_begin_login_fails_loud_when_state_store_down(self):
		"""Redis is the sole expiry authority, so a DOWN state
		store must make ``begin_login`` FAIL LOUD — a 500-class exception propagates
		— never return a fake success or an unusable ceremony with no server-side
		state (the bundle then degrades to no-op; the begin-side error
		surfaces). We stub the narrowest seam ``state.store_ceremony`` delegates to
		(the raw JSON write ``_put_json``) to simulate the outage, and assert the
		injected failure escapes uncaught — begin_login never swallows it."""
		self._request("/api/method/passkeys.passkey.begin_login")
		with patch("passkeys.state._put_json", side_effect=redis.exceptions.ConnectionError("store down")):
			with self.assertRaises(redis.exceptions.ConnectionError):
				passkey.begin_login()

	def test_rp_change_before_login_mint_refuses_session(self):
		user = self._user()
		auth, _ = self._enroll(user)
		begun, binder = self._begin()
		credential = self._assert(auth, begun["options"], sign_count=3)
		# Straight to the database, cache untouched: the mint re-reads the RP from there.
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")
		with patch.object(passkey, "_mint_session") as mint, self.assertRaises(CeremonyExpired):
			self._verify(begun["state_id"], credential, binder)
		mint.assert_not_called()

	def test_stale_existing_login_credential_has_non_signal_error(self):
		from passkeys.errors import CredentialNotForThisSite

		user = self._user()
		auth, _ = self._enroll(user)
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "rp_id", "old.example.com")
		begun, binder = self._begin()
		with (
			patch.object(passkey, "_track_verify_failure") as failed,
			self.assertRaises(CredentialNotForThisSite),
		):
			self._verify(begun["state_id"], self._assert(auth, begun["options"]), binder)
		failed.assert_not_called()

	def test_uv_setup_rp_binding_and_legacy_refusal(self):
		for change in ("unchanged", "changed", "legacy"):
			with self.subTest(change=change):
				# v15's core limiter keys by "rl:<cmd>:<ip>" with no window suffix and cmd is
				# empty here, so begin/verify/complete_uv_setup share one 5-per-300s counter;
				# each leg is three calls, so clear it per leg (as test_second_factor does).
				frappe.cache.delete_keys("rl:")
				frappe.set_user("Administrator")
				arrange_settings(self, passkey_rp_id=RP_ID)
				user = self._user()
				auth, _ = self._enroll(user, seed=change, uv=False)
				begun, binder = self._begin()
				with self.assertRaises(UVSetupRequired):
					self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True), binder)
				setup_id = frappe.local.response["setup_id"]
				record = state.get_uv_setup(setup_id)
				self.assertEqual(record["rp_id"], RP_ID)
				if change == "legacy":
					state.consume_uv_setup(setup_id)
					record.pop("rp_id")
					setup_id = state.store_uv_setup(record)
				elif change == "changed":
					# Straight to the database, cache untouched, as in the mint test above.
					frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")
				self._request("/api/method/passkeys.passkey.complete_uv_setup", binder=binder)
				with patch.object(passkey, "_mint_session") as mint:
					if change == "unchanged":
						passkey.complete_uv_setup(setup_id, PWD)
						mint.assert_called_once_with(user)
					else:
						with self.assertRaises(CeremonyExpired):
							passkey.complete_uv_setup(setup_id, PWD)
						mint.assert_not_called()

	def test_native_assertion_completes_with_only_app_origin(self):
		user = self._user()
		auth, _ = self._enroll(user)
		origin = "android:apk-key-hash:" + "a" * 43
		arrange_settings(self, passkey_origins="", passkey_app_origins=origin)
		with patch.dict(frappe.conf, {"host_name": "https://outside.test"}):
			begun, binder = self._begin()
			assertion = auth.assertion(
				challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=origin, uv=True
			)
			with patch.object(passkey, "_mint_session") as mint:
				self._verify(begun["state_id"], assertion, binder)
			mint.assert_called_once_with(user)
