# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Second-factor (password → passkey step-up) battery on the live bench.
Drives the two-leg flow end to end with
the soft authenticator: leg 1 verifies the password via core's own
``authenticate`` and returns core's ``verification``/``tmp_id`` envelope; leg 2
verifies the passkey assertion, re-runs core-equivalent re-authentication,
and mints via the one ``login_as`` choke point.

Covered: full 2-leg success; wrong password ⇒ no challenge; wrong/absent
assertion ⇒ typed re-arm with an attempt cap of 3 then terminal; binder
set-if-absent on leg 1 (no prior ``begin_login``); mid-ceremony password
change AND user-disable both fail closed; OTP fallback knob ON completes
via core OTP, knob OFF refuses server-side; the two-way 2FA floor guard; and
compose-with-core-OTP (dispatch, never stack)."""

from contextlib import nullcontext
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import frappe
from frappe.auth import CookieManager, LoginManager, get_cached_user_pass, validate_auth
from frappe.core.doctype.user.user import update_password as complete_password_reset
from frappe.sessions import Session
from frappe.utils import set_request
from frappe.utils.password import check_password, set_encrypted_password, update_password

from passkeys import auth_hooks, passkey, session, state
from passkeys.api import registration
from passkeys.errors import CeremonyExpired, PasskeyConfirmationRequired
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	REQUEST_HOST_URL_CONF,
	SPOOFED_BASE_URL,
	SPOOFED_HOST,
	SPOOFED_HOST_HEADERS,
	IntegrationTestCase,
	WebAuthnAssertMixin,
	arrange_saveable_system_settings,
	arrange_settings,
	keep_settings,
)
from passkeys.tests.factories import make_too_deep_json, make_too_deep_mapping, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url, b64url_decode

RP_ID = "example.com"
ORIGIN = "https://example.com"
PWD = "Secret_passw0rd_9x!"


def _login_returning_the_reset_link(self):
	"""Core's ``LoginManager.login`` up to its forced reset, as releases before Frappe 16.36 have it."""
	self.authenticate(*get_cached_user_pass())
	if self.force_user_to_reset_password():
		doc = frappe.get_doc("User", self.user)
		frappe.local.response["redirect_to"] = doc._reset_password(send_email=False, password_expired=True)
		frappe.local.response["message"] = "Password Reset"
		return False
	raise AssertionError("no forced reset")


def _login_emailing_the_reset_link(self):
	"""The same, as Frappe 16.36 and later have it."""
	self.authenticate(*get_cached_user_pass())
	if self.force_user_to_reset_password():
		frappe.get_doc("User", self.user)._reset_password(send_email=True, password_expired=True)
		frappe.local.response["message"] = "Password Reset"
		return False
	raise AssertionError("no forced reset")


def _guest_request(path, *, headers=None, **form):
	frappe.set_user("Guest")  # before the form: it empties form_dict
	set_request(method="POST", path=path, headers=headers)
	frappe.local.cookie_manager = CookieManager()
	frappe.local.request_ip = frappe.generate_hash(length=12)
	frappe.local.form_dict = frappe._dict({key: value for key, value in form.items() if value is not None})
	frappe.local.response = frappe._dict()


def _resumed_request(path, *, headers=None, **form):
	"""A request as core starts it: the session resumed from its cookie, then the
	``Authorization`` header checked."""
	_guest_request(path, headers=headers, **form)
	frappe.local.login_manager = LoginManager()
	validate_auth()


def _session_cookie(user) -> dict:
	"""The cookie of a session started for ``user`` as a sign-in starts one."""
	_guest_request("/api/method/frappe.auth.get_logged_user")
	return {"Cookie": f"sid={Session(user=user, user_type='System User').sid}"}


def _api_key_header(user) -> dict:
	api_key, api_secret = frappe.generate_hash(length=15), frappe.generate_hash(length=15)
	frappe.db.set_value("User", user, "api_key", api_key)
	set_encrypted_password("User", user, api_secret, "api_secret")
	return {"Authorization": f"token {api_key}:{api_secret}"}


def assert_no_reset_from_the_password(
	testcase, user, sendmail, message, *, path="/api/method/login", cmd=None
):
	"""Core's login with only ``user``'s expired password is refused with ``message`` and leaves no reset
	key, link or email, so a key it generated completes no reset. Frappe develop logs in on the
	``/api/method/login`` path only, so elsewhere only the outcome is checked."""
	from frappe.core.doctype.user import user as user_module

	method = "frappe.core.doctype.user.user.update_password"
	sendmail.reset_mock()
	_guest_request(path, usr=user, pwd=PWD, cmd=cmd)
	refusal = None
	with patch.object(user_module, "sha256_hash", wraps=user_module.sha256_hash) as hashed:
		try:
			LoginManager()
		except frappe.AuthenticationError as error:
			refusal = error
	if path == "/api/method/login":
		testcase.assertIsNotNone(refusal)
	if refusal is not None:
		testcase.assertIn(message, str(refusal))
		testcase.assertTrue(hashed.called)  # core generated a key, which the loop below tries
	testcase.assertNotIn("redirect_to", frappe.local.response)
	testcase.assertFalse(frappe.db.get_value("User", user, "reset_password_key"))
	sendmail.assert_not_called()
	for key in {call.args[0] for call in hashed.call_args_list}:
		_guest_request(f"/api/method/{method}", cmd=method, key=key)
		frappe.local.login_manager = LoginManager()
		complete_password_reset("Reset_passw0rd_4z!", key=key)
		testcase.assertEqual(frappe.local.response.get("http_status_code"), 410)
	testcase.assertEqual(check_password(user, PWD), user)


class _LoginTarget:
	def __init__(self, user):
		self.user = user


class SecondFactorTest(WebAuthnAssertMixin, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		frappe.local.flags.pop("passkey_login", None)
		arrange_settings(
			self,
			doctype="System Settings",
			enable_two_factor_auth=1,
			two_factor_method="OTP App",
			disable_user_pass_login=0,
		)
		arrange_settings(
			self,
			passkey_rp_id=RP_ID,
			passkey_origins=ORIGIN,
			login_with_passkey=0,
			passkey_as_second_factor=1,
			passkey_2fa_allow_otp_fallback=0,
			passkey_sign_count_hard_fail=0,
		)

		# a role that carries core 2FA, so should_run_2fa(user) is True for the
		# users we opt in (drives pwd retention + OTP fallback availability).
		self._role = self._ensure_2fa_role()

		self._ip = frappe.generate_hash(length=12)

	def tearDown(self):
		# Session creation commits these fixtures before the class-end rollback.
		super().tearDown()
		sign_in("Administrator")
		frappe.db.sql("delete from `tabWebAuthn Credential` where user like 'passkey-test-%%'")
		frappe.db.sql("delete from `tabWebAuthn User Handle` where user like 'passkey-test-%%'")
		for user in frappe.get_all("User", filters={"email": ["like", "passkey-test-%"]}, pluck="name"):
			delete_fixture("User", user, force=1, ignore_permissions=True, delete_permanently=True)

	def _ensure_2fa_role(self) -> str:
		name = "Passkey 2FA Test Role"
		original = frappe.db.get_value("Role", name, "two_factor_auth", as_dict=True)

		def restore_role():
			if original is None:
				delete_fixture("Role", name, force=1, ignore_permissions=True, delete_permanently=True)
			else:
				frappe.db.set_value(
					"Role", name, "two_factor_auth", original.two_factor_auth, update_modified=False
				)

		self.addCleanup(restore_role)
		if original is None:
			frappe.get_doc(
				{"doctype": "Role", "role_name": name, "two_factor_auth": 1, "desk_access": 0}
			).insert(ignore_permissions=True)
		else:
			frappe.db.set_value("Role", name, "two_factor_auth", 1, update_modified=False)
		return name

	# -- fixtures -----------------------------------------------------------

	def _user(self, *, otp_capable=False) -> str:
		user = make_user(self, password=PWD, roles=(self._role,) if otp_capable else ())
		if otp_capable:
			# force the OTP-App verification path away from the email branch
			# (twofactor stores this Default under parent="__2fa")
			from frappe.twofactor import set_default

			set_default(user + "_otplogin", 1)
		return user

	def _enroll(self, user, seed="sf") -> SoftAuthenticator:
		sign_in(user)
		state.set_sudo_window(frappe.session.sid, {"user": user, "seeded_by": "password"}, ttl=600)
		self._request("/api/method/passkeys.api.registration.begin_registration")
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed=f"{seed}-{self._ip}")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id=RP_ID,
			origin=ORIGIN,
			uv=True,
			credprops_rk=True,
		)
		registration.verify_registration(begun["state_id"], credential)
		handle = frappe.db.get_value("WebAuthn User Handle", {"user": user}, "handle")
		auth.user_handle = b64url_decode(handle)
		frappe.set_user("Guest")
		return auth

	# -- request harness ----------------------------------------------------

	def _request(self, path, *, binder=None, usr=None, pwd=None, headers=(), base_url=None):
		cookie = [("Cookie", f"{state.BINDER_COOKIE}={binder}")] if binder else []
		set_request(method="POST", path=path, headers=[*headers, *cookie] or None, base_url=base_url)
		frappe.local.cookie_manager = CookieManager()
		frappe.local.request_ip = self._ip
		frappe.local.form_dict = frappe._dict()
		frappe.local.response = frappe._dict()
		frappe.local.login_manager = None  # endpoint builds a fresh one per leg
		if usr is not None:
			frappe.local.form_dict["usr"] = usr
			frappe.local.form_dict["pwd"] = pwd

	def _leg1(self, usr, pwd, binder=None, headers=(), base_url=None):
		self._request(
			"/api/method/passkeys.passkey.login_with_password",
			binder=binder,
			usr=usr,
			pwd=pwd,
			headers=headers,
			base_url=base_url,
		)
		passkey.login_with_password(usr, pwd)
		resp = frappe.local.response
		set_binder = frappe.local.cookie_manager.cookies.get(state.BINDER_COOKIE)
		return resp, (set_binder["value"] if set_binder else None)

	def _leg2(self, state_id, credential, binder, headers=(), base_url=None):
		self._request(
			"/api/method/passkeys.passkey.verify_second_factor",
			binder=binder,
			headers=headers,
			base_url=base_url,
		)
		return passkey.verify_second_factor(state_id, credential)

	# ======================================================================
	# full 2-leg success
	# ======================================================================

	def test_password_plus_passkey_two_leg_success_mints_session(self):
		user = self._user()
		auth = self._enroll(user)

		resp, binder = self._leg1(user, PWD)
		self.assertTrue(binder)  # leg 1 minted the binder with no prior begin_login
		self.assertEqual(resp["verification"]["method"], "Passkey")
		self.assertIn("options", resp["verification"])
		self.assertTrue(resp["tmp_id"])

		credential = self._assert(auth, resp["verification"]["options"], sign_count=7)
		self._leg2(resp["tmp_id"], credential, binder)

		self.assertEqual(frappe.session.user, user)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), 7)

	def test_passkey_only_user_two_factor_mints_via_flag_and_seeds_passkey_window(self):
		"""A ``passkey_only_login=1`` user completes password+passkey 2FA.
		Leg 2 (verify_second_factor) sets ``frappe.local.flags.passkey_login`` before
		``login_as`` (passkey.py ~:549), so the REAL ``on_login`` veto EXEMPTS the mint
		via that flag — a flagged user is not locked out of their own 2FA — and
		``seed_sudo_window`` classifies the window "passkey", not "external". The
		second-factor analog of test_login_api's passkey_only passwordless round-trip."""
		user = self._user()
		auth = self._enroll(user)
		frappe.db.set_value(
			"WebAuthn User Handle", {"user": user}, "passkey_only_login", 1, update_modified=False
		)
		frappe.local.flags.pop("passkey_login", None)  # a leaked flag would false-pass

		resp, binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=7)
		frappe.local.flags.pop("passkey_login", None)  # prove leg 2 sets the flag itself
		self._leg2(resp["tmp_id"], credential, binder)

		# the veto let the flagged user's 2FA mint through (its own passkey_login flag)
		self.assertEqual(frappe.session.user, user)
		window = state.get_sudo_window(frappe.session.sid)
		self.assertEqual((window or {}).get("seeded_by"), "passkey")

	def test_mode_off_refuses_before_authentication(self):
		user = self._user()
		self._enroll(user)  # enroll while a mode is still on
		arrange_settings(self, passkey_as_second_factor=0)
		with self.assertRaises(frappe.AuthenticationError):
			self._leg1(user, PWD)

	# ======================================================================
	# wrong password ⇒ no challenge
	# ======================================================================

	def test_wrong_password_no_challenge(self):
		user = self._user()
		self._enroll(user)
		with self.assertRaises(frappe.AuthenticationError):
			self._leg1(user, "wrong-password")
		# no passkey challenge was ever minted
		self.assertNotIn("verification", frappe.local.response)
		self.assertEqual(frappe.session.user, "Guest")

	# ======================================================================
	# failed passkey ⇒ typed re-arm, attempt cap 3, then terminal
	# ======================================================================

	def test_failed_passkey_rearms_then_caps_at_three(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		sid = resp["tmp_id"]

		# a valid-membership assertion signed over the WRONG challenge fails the
		# crypto check → the state is re-armed with a fresh challenge (attempt 1,2).
		for _attempt in range(2):
			bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
			with self.assertRaises(CeremonyExpired):
				self._leg2(sid, bad, binder)
			fresh = frappe.local.response.get("state_id")
			self.assertTrue(fresh, "expected a re-armed state_id in the 401 body")
			self.assertIn("options", frappe.local.response.get("verification", {}))
			sid = fresh

		# third failure hits the cap → terminal: CeremonyExpired with NO re-arm
		bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
		with self.assertRaises(CeremonyExpired):
			self._leg2(sid, bad, binder)
		self.assertIsNone(frappe.local.response.get("state_id"))
		self.assertEqual(frappe.session.user, "Guest")

	def test_failed_passkey_then_retry_succeeds_on_rearmed_state(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)

		bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
		with self.assertRaises(CeremonyExpired):
			self._leg2(resp["tmp_id"], bad, binder)
		fresh_sid = frappe.local.response["state_id"]
		fresh_options = frappe.local.response["verification"]["options"]

		# retry the re-armed state with a good assertion → success
		good = self._assert(auth, fresh_options, sign_count=4)
		self._leg2(fresh_sid, good, binder)
		self.assertEqual(frappe.session.user, user)

	def test_absent_binder_on_leg2_fails_closed(self):
		user = self._user()
		auth = self._enroll(user)
		resp, _binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"])
		with self.assertRaises(frappe.AuthenticationError):
			self._leg2(resp["tmp_id"], credential, binder=None)
		self.assertEqual(frappe.session.user, "Guest")

	def test_spoofed_host_headers_never_widen_the_accepted_origins_or_rp_id(self):
		"""RP ID and origins come from pinned settings only, never from the request: a
		second factor made on a sibling subdomain, or for another RP ID, is refused even
		when Host and X-Forwarded-Host name it."""
		self.addCleanup(set_request, method="POST", path="/")
		user = self._user()
		auth = self._enroll(user)
		with patch.dict(frappe.conf, REQUEST_HOST_URL_CONF):
			for rp_id, origin in ((RP_ID, f"https://{SPOOFED_HOST}"), (SPOOFED_HOST, ORIGIN)):
				with self.subTest(rp_id=rp_id, origin=origin):
					frappe.cache.delete_keys("rl:")
					frappe.set_user("Guest")
					resp, binder = self._leg1(
						user, PWD, headers=SPOOFED_HOST_HEADERS, base_url=SPOOFED_BASE_URL
					)
					options = resp["verification"]["options"]
					self.assertEqual(options["rpId"], RP_ID)
					credential = auth.assertion(
						challenge_b64=options["challenge"], rp_id=rp_id, origin=origin
					)
					with self.assertRaises(frappe.AuthenticationError):
						self._leg2(
							resp["tmp_id"],
							credential,
							binder,
							headers=SPOOFED_HOST_HEADERS,
							base_url=SPOOFED_BASE_URL,
						)
					self.assertEqual(frappe.session.user, "Guest")

	def test_cross_ceremony_membership_miss_is_refused(self):
		# an assertion from a credential that is NOT in this ceremony's allow-list
		user = self._user()
		self._enroll(user, seed="owned")
		stranger = SoftAuthenticator(seed=f"stranger-{self._ip}")
		stranger.user_handle = b"\x02" * 16
		resp, binder = self._leg1(user, PWD)
		bogus = self._assert(stranger, resp["verification"]["options"])
		with self.assertRaises(CeremonyExpired):  # re-arm path (membership miss)
			self._leg2(resp["tmp_id"], bogus, binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_user_handle_of_another_user_is_refused(self):
		user = self._user()
		auth = self._enroll(user)
		other_handle = b64url(self._enroll(self._user(), seed="other").user_handle)
		resp, binder = self._leg1(user, PWD)
		state_id, options = resp["tmp_id"], resp["verification"]["options"]
		for handle in (other_handle, b64url(b"\x03" * 16)):
			with self.subTest(handle=handle):
				credential = self._assert(auth, options)
				credential["response"]["userHandle"] = handle
				with self.assertRaises(CeremonyExpired):  # re-arm path, no session
					self._leg2(state_id, credential, binder)
				self.assertEqual(frappe.session.user, "Guest")
				state_id = frappe.local.response["state_id"]
				options = frappe.local.response["verification"]["options"]

	def test_absent_user_handle_is_accepted(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=3)
		credential["response"]["userHandle"] = None
		self._leg2(resp["tmp_id"], credential, binder)
		self.assertEqual(frappe.session.user, user)

	def test_lower_sign_count_is_flagged_or_refused_by_setting_and_a_replay_is_refused(self):
		"""Hard-fail on Sign Count Regression at the second factor: off, a lower counter
		signs in, flags the passkey and emails its owner; on, it is refused. An equal non-zero
		counter is always refused, and the stored counter never moves down."""
		user = self._user()
		auth = self._enroll(user)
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
				resp, binder = self._leg1(user, PWD)
				credential = self._assert(auth, resp["verification"]["options"], sign_count=asserted)
				with patch("passkeys.notifications.notify_credential_flagged") as notify:
					if proceeds:
						self._leg2(resp["tmp_id"], credential, binder)
					else:
						with self.assertRaises(frappe.AuthenticationError):
							self._leg2(resp["tmp_id"], credential, binder)
				self.assertEqual(frappe.session.user, user if proceeds else "Guest")
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), stored)
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "flagged"), int(proceeds))
				self.assertEqual(notify.called, proceeds)

	# ======================================================================
	# mid-ceremony revocation must NOT mint a session
	# ======================================================================

	def test_password_change_between_legs_blocks_session(self):
		# pwd is cached only under the fallback conjunction (2FA-capable + knob on)
		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=6)

		# the canonical compromise response: password rotated mid-ceremony
		update_password(user, "A_Different_passw0rd_2y!")

		with self.assertRaises(frappe.AuthenticationError):
			self._leg2(resp["tmp_id"], credential, binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_password_change_blocks_when_otp_fallback_is_off(self):
		"""The password-version marker is unconditional; plaintext retention is not."""
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		record = state.consume_ceremony(resp["tmp_id"])
		self.assertIsNone(record.get("pwd"))
		self.assertTrue(record.get("password_version"))
		# Put back an equivalent one-shot state so the real leg-two path consumes it.
		state_id = state.store_ceremony(record)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=6)
		update_password(user, "A_Different_passw0rd_2y!")

		with self.assertRaises(frappe.AuthenticationError):
			self._leg2(state_id, credential, binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_external_auth_without_local_hash_retains_password_for_leg2_reauth(self):
		user = self._user()
		self._enroll(user)
		with patch.object(passkey, "_password_version", return_value=None):
			resp, _binder = self._leg1(user, PWD)
		record = state.consume_ceremony(resp["tmp_id"])
		self.assertEqual(record.get("pwd"), PWD)
		self.assertIsNone(record.get("password_version"))

	def test_credential_disabled_between_legs_blocks_session(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=6)

		frappe.db.set_value("WebAuthn Credential", {"user": user}, "enabled", 0, update_modified=False)

		with self.assertRaises(frappe.AuthenticationError):
			self._leg2(resp["tmp_id"], credential, binder)
		self.assertEqual(frappe.session.user, "Guest")

	def test_completed_second_factor_state_cannot_be_replayed(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		# counter 0 → 0 passes the replay check, so only the single-use state refuses
		credential = self._assert(auth, resp["verification"]["options"], sign_count=0)
		self._leg2(resp["tmp_id"], credential, binder)
		self.assertEqual(frappe.session.user, user)

		frappe.set_user("Guest")
		with self.assertRaises(CeremonyExpired):
			self._leg2(resp["tmp_id"], credential, binder)
		self.assertNotIn("state_id", frappe.local.response)
		self.assertEqual(frappe.session.user, "Guest")

	def test_state_minted_for_another_ceremony_cannot_finish_second_factor(self):
		"""A complete leg-one record retyped to another ceremony is refused by both leg-two
		consumers before any assertion or OTP hand-off. Counter 0 keeps each case clear of
		the replay check."""
		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		auth = self._enroll(user)
		for ceremony_type in ("login", "confirm", "register"):
			with self.subTest(ceremony_type=ceremony_type):
				# v15 keys every @rate_limit on this harness to one counter; keep each leg clear
				frappe.cache.delete_keys("rl:")
				resp, binder = self._leg1(user, PWD)
				record = {**state.consume_ceremony(resp["tmp_id"]), "type": ceremony_type}
				credential = self._assert(auth, resp["verification"]["options"], sign_count=0)
				with self.assertRaises(CeremonyExpired):
					self._leg2(state.store_ceremony(record), credential, binder)
				self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=binder)
				with self.assertRaises(CeremonyExpired):
					passkey.fallback_to_otp(state.store_ceremony(record))
				self.assertNotIn("tmp_id", frappe.local.response)
				self.assertEqual(frappe.session.user, "Guest")

	def test_one_assertion_cannot_serve_as_both_factors_of_a_sign_in(self):
		"""Leg two takes only the leg-one state of this flow's own password check: an assertion
		over a passwordless challenge, or another flow's leg-one state, mints nothing. The same
		assertion then signs in passwordless, for a core-2FA user with both modes on, with no
		second-factor step."""
		arrange_settings(self, login_with_passkey=1)
		user = self._user(otp_capable=True)
		auth = self._enroll(user)

		self._request("/api/method/passkeys.passkey.begin_login")
		begun = passkey.begin_login()
		binder = frappe.local.cookie_manager.cookies[state.BINDER_COOKIE]["value"]
		login_assertion = self._assert(auth, begun["options"], sign_count=5)

		resp, _binder = self._leg1(user, PWD, binder=binder)
		with self.assertRaises(CeremonyExpired):
			self._leg2(resp["tmp_id"], login_assertion, binder)
		self.assertIn("state_id", frappe.local.response)  # refused by verification, so re-armed
		self.assertEqual(frappe.session.user, "Guest")

		other_flow, _other_binder = self._leg1(user, PWD)
		credential = self._assert(auth, other_flow["verification"]["options"], sign_count=4)
		with self.assertRaises(frappe.AuthenticationError) as refused:
			self._leg2(other_flow["tmp_id"], credential, binder)
		self.assertNotIsInstance(refused.exception, CeremonyExpired)  # the binder, not a retry
		self.assertEqual(frappe.session.user, "Guest")

		self._request("/api/method/passkeys.passkey.verify_login", binder=binder)
		passkey.verify_login(begun["state_id"], login_assertion)
		self.assertEqual(frappe.session.user, user)
		self.assertNotIn("verification", frappe.local.response)
		self.assertNotIn("tmp_id", frappe.local.response)

	def test_user_disabled_between_legs_blocks_session(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		credential = self._assert(auth, resp["verification"]["options"], sign_count=6)

		frappe.db.set_value("User", user, "enabled", 0)  # admin disable mid-flow

		with self.assertRaises(frappe.AuthenticationError):
			self._leg2(resp["tmp_id"], credential, binder)
		self.assertEqual(frappe.session.user, "Guest")
		frappe.db.set_value("User", user, "enabled", 1)  # let the sweep delete it

	# ======================================================================
	# final on_login enforcement: stock/core/alternate paths cannot bypass
	# ======================================================================

	def _run_login_veto(self, user, *, path="/api/method/login", **form_values):
		frappe.set_user("Guest")
		frappe.local.flags.pop("passkey_login", None)
		self._request(path)
		frappe.form_dict.update(form_values)
		return auth_hooks.on_login_veto(login_manager=_LoginTarget(user))

	def test_uncovered_user_stock_login_is_vetoed(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		with self.assertRaises(frappe.AuthenticationError):
			self._run_login_veto(user)

	def test_alternate_login_is_also_vetoed_for_enrolled_user(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		# No request-path heuristic: email-link/social/LDAP post_login reaches the
		# same final hook and cannot silently bypass the selected second factor.
		with self.assertRaises(frappe.AuthenticationError):
			self._run_login_veto(user, path="/api/method/frappe.www.login.login_via_key")

	def test_verified_passkey_leg_passes_final_veto(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		frappe.set_user("Guest")
		frappe.local.flags.passkey_login = True
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LoginTarget(user)))

	def test_one_time_otp_fallback_marker_passes_then_replay_fails(self):
		user = self._user(otp_capable=True)
		self._enroll(user)
		tmp_id = frappe.generate_hash()
		state.store_otp_fallback(tmp_id, {"v": 1, "user": user})
		self.assertIsNone(self._run_login_veto(user, tmp_id=tmp_id, otp="123456"))
		with self.assertRaises(frappe.AuthenticationError):
			self._run_login_veto(user, tmp_id=tmp_id, otp="123456")

	def test_otp_marker_cannot_be_consumed_by_a_diverted_core_login_route(self):
		user = self._user(otp_capable=True)
		self._enroll(user)
		tmp_id = frappe.generate_hash()
		state.store_otp_fallback(tmp_id, {"v": 1, "user": user})
		with patch("frappe.twofactor.should_run_2fa", return_value=True):
			for path, cmd in (
				("/api/method/frappe.www.login.login_via_key", None),
				("/api/method/login", "frappe.www.login.login_via_key"),
			):
				with self.subTest(path=path), self.assertRaises(frappe.AuthenticationError):
					self._run_login_veto(user, path=path, cmd=cmd, tmp_id=tmp_id, otp="invalid")
		self.assertEqual(state.get_otp_fallback(tmp_id).get("user"), user)
		# The rejected route did not burn the marker; a core OTP completion can use it.
		self.assertIsNone(self._run_login_veto(user, tmp_id=tmp_id, otp="123456"))

	def test_diverted_email_key_login_seeds_only_external_sudo(self):
		from frappe.auth import LoginManager
		from frappe.handler import execute_cmd
		from frappe.www.login import _generate_temporary_login_link

		attacker = self._user()
		victim = self._user()
		self._enroll(victim)
		arrange_settings(self, passkey_as_second_factor=0)
		arrange_settings(self, login_with_passkey=1)
		arrange_settings(self, passkey_allow_first_enrollment_on_external_login=1)

		link = _generate_temporary_login_link(victim, expiry=10)
		key = parse_qs(urlparse(link).query)["key"][0]
		self._request("/")
		frappe.local.flags.pop("passkey_login", None)
		frappe.local.flags.pop("passkeys_password_login", None)
		frappe.local.login_manager = LoginManager()
		set_request(method="GET", path="/api/method/login")
		frappe.local.form_dict.update(
			{"usr": attacker, "pwd": PWD, "cmd": "frappe.www.login.login_via_key", "key": key}
		)
		frappe.local.login_manager.login()
		self.assertEqual(frappe.session.user, attacker)
		execute_cmd("frappe.www.login.login_via_key")

		self.assertEqual(frappe.session.user, victim)
		self.assertEqual(session.get_window(victim)["seeded_by"], "external")
		with self.assertRaises(PasskeyConfirmationRequired):
			session.require_management_sudo(session.require_caller())
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="explicit")

	def test_otp_fallback_marker_is_user_bound(self):
		user = self._user(otp_capable=True)
		other = self._user(otp_capable=True)
		self._enroll(user)
		self._enroll(other, seed="sf-other")
		tmp_id = frappe.generate_hash()
		state.store_otp_fallback(tmp_id, {"v": 1, "user": other})
		with self.assertRaises(frappe.AuthenticationError):
			self._run_login_veto(user, tmp_id=tmp_id, otp="123456")
		self.assertEqual(state.get_otp_fallback(tmp_id).get("user"), other)
		self.assertIsNone(self._run_login_veto(other, tmp_id=tmp_id, otp="123456"))

	def test_otp_marker_is_not_consumed_after_core_2fa_policy_is_removed(self):
		user = self._user(otp_capable=True)
		self._enroll(user)
		tmp_id = frappe.generate_hash()
		state.store_otp_fallback(tmp_id, {"v": 1, "user": user})
		with patch("frappe.twofactor.should_run_2fa", return_value=False):
			with self.assertRaises(frappe.AuthenticationError):
				self._run_login_veto(user, tmp_id=tmp_id, otp="123456")
		# A policy race cannot burn the marker; a genuinely covered core OTP leg can.
		with patch("frappe.twofactor.should_run_2fa", return_value=True):
			self.assertIsNone(self._run_login_veto(user, tmp_id=tmp_id, otp="123456"))

	def test_reset_key_v2_trailing_slash_changes_password_but_mints_only_guest(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		method = "frappe.core.doctype.user.user.update_password"
		self._request(f"/api/v2/method/{method}/")
		link = frappe.get_doc("User", user)._reset_password(send_email=False)
		key = parse_qs(urlparse(link).query)["key"][0]
		frappe.local.form_dict.update({"cmd": method, "key": key})
		frappe.local.login_manager = LoginManager()
		# LoginManager may resume the test harness's prior cookie; the public reset
		# endpoint is a Guest request, so pin the real attack/recovery boundary.
		frappe.set_user("Guest")
		new_password = "Reset_passw0rd_4z!"

		complete_password_reset(new_password, key=key)

		self.assertEqual(frappe.local.login_manager.user, "Guest")
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(check_password(user, new_password), user)

	def test_arbitrary_login_cannot_claim_password_reset_exemption(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		with self.assertRaises(frappe.AuthenticationError):
			self._run_login_veto(user, key="valid-reset-key")

	def test_missing_encryption_key_never_stores_plaintext_password(self):
		user = self._user(otp_capable=False)
		self._enroll(user)
		original = frappe.local.conf.get("encryption_key")
		self.addCleanup(frappe.local.conf.__setitem__, "encryption_key", original)
		frappe.local.conf["encryption_key"] = None
		with patch("passkeys.state.store_ceremony") as store:
			with self.assertRaisesRegex(frappe.AuthenticationError, "encryption key"):
				self._leg1(user, PWD)
		store.assert_not_called()

	# ======================================================================
	# OTP fallback knob — both directions
	# ======================================================================

	def test_otp_fallback_on_completes_via_core_otp(self):
		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		# leg 1 offered the fallback (user OTP-capable ∧ knob on)
		self.assertTrue(resp["verification"]["fallback"]["otp"])

		# the user gives up on the passkey and takes the code instead
		self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=binder)
		passkey.fallback_to_otp(resp["tmp_id"])
		# core's OTP envelope rode back (a non-passkey verification + tmp_id)
		self.assertTrue(frappe.local.response.get("tmp_id"))
		self.assertNotEqual(frappe.local.response.get("verification", {}).get("method"), "Passkey")

	def test_otp_fallback_records_risk_event_in_activity_log(self):
		"""FIDO-downgrade telemetry: when ``fallback_to_otp`` actually runs
		(a passkey holder chooses phishable OTP), it writes a ``RISK_FALLBACK_USED`` row to the Activity Log. The envelope test above
		asserts only the core-OTP hand-off; this pins that the risk-event row is real."""
		from passkeys import notifications

		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		self._enroll(user)
		resp, binder = self._leg1(user, PWD)

		self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=binder)
		passkey.fallback_to_otp(resp["tmp_id"])

		contents = set(frappe.get_all("Activity Log", filters={"user": user}, pluck="content"))
		self.assertIn(f"passkeys:{notifications.RISK_FALLBACK_USED}", contents)

	def test_otp_fallback_off_is_refused_server_side(self):
		# knob OFF: no downgrade offered in the envelope AND a direct call refused
		arrange_settings(self, passkey_2fa_allow_otp_fallback=0)
		user = self._user(otp_capable=True)
		self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		self.assertFalse(resp["verification"]["fallback"]["otp"])

		self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=binder)
		with self.assertRaises(frappe.AuthenticationError):
			passkey.fallback_to_otp(resp["tmp_id"])

	def test_failed_passkey_then_otp_fallback_still_completes(self):
		# a failed leg-2 re-arm must not destroy the OTP-fallback capability
		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)

		bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
		with self.assertRaises(CeremonyExpired):
			self._leg2(resp["tmp_id"], bad, binder)
		fresh_sid = frappe.local.response["state_id"]

		self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=binder)
		passkey.fallback_to_otp(fresh_sid)
		self.assertTrue(frappe.local.response.get("tmp_id"))

	def test_otp_fallback_requires_the_binder_bound_at_the_password_step(self):
		"""Login-CSRF defence on the OTP hand-off: a password step begun in another
		browser never starts core's OTP sign-in in this one."""
		from passkeys import notifications

		arrange_settings(self, passkey_2fa_allow_otp_fallback=1)
		user = self._user(otp_capable=True)
		self._enroll(user)
		for wrong in (None, frappe.generate_hash()):
			with self.subTest(binder=wrong):
				# fallback_to_otp allows 5 per 300 s; on v15 leg 1 spends the same counter
				frappe.cache.delete_keys("rl:")
				resp, _binder = self._leg1(user, PWD)
				self.assertTrue(resp["verification"]["fallback"]["otp"])
				self._request("/api/method/passkeys.passkey.fallback_to_otp", binder=wrong)
				with self.assertRaisesRegex(frappe.AuthenticationError, "could not be verified"):
					passkey.fallback_to_otp(resp["tmp_id"])
				self.assertIsNone(frappe.local.response.get("tmp_id"))  # core's OTP never started
		contents = set(frappe.get_all("Activity Log", filters={"user": user}, pluck="content"))
		self.assertNotIn(f"passkeys:{notifications.RISK_FALLBACK_USED}", contents)

	# ======================================================================
	# compose with core OTP — dispatch, never stack
	# ======================================================================

	def test_compose_passkey_holder_gets_passkey_passwordless_of_otp(self):
		user = self._user(otp_capable=True)  # core 2FA covers this user
		self._enroll(user)
		resp, _binder = self._leg1(user, PWD)
		# a passkey holder is dispatched to the passkey, NOT stacked onto OTP
		self.assertEqual(resp["verification"]["method"], "Passkey")

	def test_compose_passkeyless_user_gets_core_otp(self):
		user = self._user(otp_capable=True)  # 2FA-covered but NO credential enrolled
		resp, _binder = self._leg1(user, PWD)
		# no passkey ⇒ core's OTP dispatch fires (verification set, not Passkey)
		self.assertTrue(resp.get("tmp_id"))
		self.assertNotEqual(resp.get("verification", {}).get("method"), "Passkey")

	# ======================================================================
	# 2FA floor — BOTH directions
	# ======================================================================

	def test_floor_forward_settings_refuse_enabling_without_core_2fa(self):
		# forward half: Passkey Settings validator refuses passkey_as_second_factor
		# while core enable_two_factor_auth is off
		arrange_settings(
			self,
			doctype="System Settings",
			enable_two_factor_auth=0,
			two_factor_method="OTP App",
			disable_user_pass_login=0,
		)
		doc = frappe.get_doc("Passkey Settings")
		doc.passkey_as_second_factor = 1
		# The refusal says how to fix it: tick core's checkbox, or untick this one.
		with self.assertRaisesRegex(frappe.ValidationError, "or untick 'Passkey as Second Factor' and save"):
			doc.save(ignore_permissions=True)

	def test_floor_reverse_system_settings_guard_blocks_1_to_0_flip(self):
		# reverse half: the doc_events guard refuses flipping enable_two_factor_auth
		# 1→0 while passkey_as_second_factor is on (already 1 from setUp)
		arrange_saveable_system_settings(self)
		ss = frappe.get_doc("System Settings")
		ss.enable_two_factor_auth = 0
		with self.assertRaisesRegex(frappe.ValidationError, "Cannot disable Two Factor Authentication"):
			ss.save(ignore_permissions=True)
		# the floor still holds
		self.assertEqual(frappe.db.get_single_value("System Settings", "enable_two_factor_auth"), 1)

	def test_floor_reverse_system_settings_refuses_disabling_passwords_when_sf_only(self):
		# SF is the only passkey mode (setUp): enrolled users would have no login path left
		arrange_saveable_system_settings(self)
		# On a site without language/time_zone, arrange_saveable_system_settings commits in its
		# cleanup, which runs after these restores; put both saved flags back before that commit.
		keep_settings(self, "login_with_email_link", "disable_user_pass_login", doctype="System Settings")
		ss = frappe.get_doc("System Settings")
		ss.login_with_email_link = 1  # core requires a surviving login path first
		ss.disable_user_pass_login = 1
		with self.assertRaisesRegex(frappe.ValidationError, "only passkey mode"):
			ss.save(ignore_permissions=True)
		self.assertEqual(frappe.db.get_single_value("System Settings", "disable_user_pass_login"), 0)
		arrange_settings(self, login_with_passkey=1)
		ss = frappe.get_doc("System Settings")
		ss.login_with_email_link = 1
		ss.disable_user_pass_login = 1
		ss.save(ignore_permissions=True)
		self.assertEqual(frappe.db.get_single_value("System Settings", "disable_user_pass_login"), 1)

	# ======================================================================
	# C5 — a malformed credential id is a uniform 401 + re-arm (not a 500)
	# ======================================================================

	def test_garbage_credential_id_rearms_not_500(self):
		"""C5: a malformed base64url credential id past the single-use state consume
		must raise the uniform 401 (never a raw binascii/500) AND route through the
		re-arm path — so the 2FA leg is NOT burned. A retry with a valid assertion on
		the re-armed state then completes."""
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)

		# "AAAAA" = 5 base64url data chars (≡ 1 mod 4) — undecodable. Before the fix it
		# raised binascii.Error → 500 with the state already consumed (dead 2FA leg).
		garbage = {
			"id": "AAAAA",
			"rawId": "AAAAA",
			"response": {"clientDataJSON": b64url(b"{}")},
			"type": "public-key",
		}
		with self.assertRaises(CeremonyExpired):
			self._leg2(resp["tmp_id"], garbage, binder)
		fresh_sid = frappe.local.response.get("state_id")
		self.assertTrue(fresh_sid, "state must be re-armed, not burned, on a garbage id")
		fresh_options = frappe.local.response["verification"]["options"]

		good = self._assert(auth, fresh_options, sign_count=8)
		self._leg2(fresh_sid, good, binder)
		self.assertEqual(frappe.session.user, user)

	def test_an_assertion_nested_too_deeply_to_encode_rearms_like_one_that_fails_to_verify(self):
		"""Past the consume, the state is re-armed for both, and a good assertion on it signs in."""
		outcomes = {}
		for label in ("bad signature", "member nested too deeply to encode"):
			with self.subTest(label=label):
				user = self._user()
				auth = self._enroll(user, seed=label)
				resp, binder = self._leg1(user, PWD)
				credential = self._assert(auth, resp["verification"]["options"], sign_count=3)
				if label == "bad signature":
					credential["response"]["signature"] = b64url(bytes(64))
				else:
					credential["x"] = make_too_deep_mapping()
				with self.assertRaises(CeremonyExpired) as ctx:
					self._leg2(resp["tmp_id"], credential, binder)
				rearmed = frappe.local.response.get("state_id")
				outcomes[label] = (str(ctx.exception), bool(rearmed), rearmed != resp["tmp_id"])
				good = self._assert(auth, frappe.local.response["verification"]["options"], sign_count=4)
				self._leg2(rearmed, good, binder)
				self.assertEqual(frappe.session.user, user)
		self.assertEqual(len(set(outcomes.values())), 1, outcomes)
		self.assertEqual(outcomes["bad signature"][1:], (True, True))

	def test_malformed_credential_envelope_is_rejected_before_consume(self):
		user = self._user()
		auth = self._enroll(user)
		resp, binder = self._leg1(user, PWD)
		state_id = resp["tmp_id"]
		cases = (
			("encoded null", "null"),
			("encoded list", "[]"),
			("decoded list", []),
			("decoded null", None),
			("invalid JSON", "{"),
			("non-dict response", {"response": 1}),
			("null client data", {"response": {"clientDataJSON": b64url(b"null")}}),
			("list client data", {"response": {"clientDataJSON": b64url(b"[]")}}),
			("scalar client data", {"response": {"clientDataJSON": b64url(b"1")}}),
			("credential nested too deeply to parse", make_too_deep_json()),
			(
				"client data nested too deeply to parse",
				{"response": {"clientDataJSON": b64url(make_too_deep_json().encode())}},
			),
		)

		for label, malformed in cases:
			with self.subTest(label=label):
				with self.assertRaises(frappe.AuthenticationError) as ctx:
					self._leg2(state_id, malformed, binder)
				self.assertEqual(str(ctx.exception), "Passkey could not be verified.")

		good = self._assert(auth, resp["verification"]["options"], sign_count=8)
		# The harness leaves form_dict.cmd None, so every @rate_limit endpoint (leg1 +
		# each leg2) collapses onto one "rl:None:<ip>" counter; clear it before the good leg.
		frappe.cache.delete_keys("rl:")
		self._leg2(state_id, good, binder)
		self.assertEqual(frappe.session.user, user)

	# ======================================================================
	# the app's plain-password arm seeds a "password" sudo window
	# ======================================================================

	def test_email_identifier_is_trimmed_and_lowercased_before_authentication(self):
		user = self._user()
		self._leg1("  " + user.upper() + "  ", PWD)
		self.assertEqual(frappe.session.user, user)

	def test_app_plain_password_arm_seeds_password_window(self):
		"""The app's own plain-password arm (a passkey-less, 2FA-less user's
		LDAP-style finish in ``login_with_password``) mints a session whose sudo
		window is classified "password", not "external". Its endpoint path is not
		/api/method/login, so ``_classify_login_method`` would otherwise mis-seed
		"external" and re-fire the conditional-create nudge seconds after login."""
		user = self._user()  # no passkey enrolled, no 2FA role → plain finish
		self._leg1(user, PWD)
		self.assertEqual(frappe.session.user, user)
		window = state.get_sudo_window(frappe.session.sid)
		self.assertEqual((window or {}).get("seeded_by"), "password")

	# ======================================================================
	# core's forced password reset runs only where a session would be minted
	# ======================================================================

	def _expire_password(self, *users):
		"""Returns the mock standing in for ``frappe.sendmail``, which core's reset email calls (the
		test site has no outgoing Email Account to queue it with). It returns nothing, as no queued
		email: Frappe's develop line reads the returned queue row's message."""
		from frappe.utils import add_days, today

		arrange_settings(self, doctype="System Settings", force_user_to_reset_password=1)
		for user in users:
			frappe.db.set_value("User", user, "last_password_reset_date", add_days(today(), -10))
		sendmail = patch("frappe.sendmail", return_value=None)
		self.addCleanup(sendmail.stop)
		return sendmail.start()

	def _core_answer(self, user, sendmail) -> tuple:
		"""Core's own login, on this site, for a passkey-less ``user`` with an expired password: (the
		link in ``redirect_to``, an email sent)."""
		sendmail.reset_mock()
		self._request("/api/method/login", usr=user, pwd=PWD)
		LoginManager()  # this path runs core's login()
		self.assertEqual(frappe.local.response.get("message"), "Password Reset")
		answer = ("redirect_to" in frappe.local.response, sendmail.called)
		self.assertIn(answer, {(True, False), (False, True)})
		sendmail.reset_mock()
		return answer

	def _assert_reset_link_and_no_session(self, user, sendmail, core_answer):
		"""The app answers as the site's own Frappe login does (``core_answer``): the link emailed to
		the user and only "Password Reset" in the response, or the link in ``redirect_to`` and no
		email."""
		response = frappe.local.response
		self.assertEqual(response.get("message"), "Password Reset")
		self.assertEqual(("redirect_to" in response, sendmail.called), core_answer)
		if sendmail.called:
			sendmail.assert_called_once()
			self.assertEqual(sendmail.call_args.kwargs["recipients"], user)
			link = sendmail.call_args.kwargs["args"]["link"]
		else:
			link = response.get("redirect_to") or ""
		self.assertIn("/update-password?key=", link)
		self.assertIn("password_expired=true", link)
		self.assertTrue(frappe.db.get_value("User", user, "reset_password_key"))
		self.assertEqual(frappe.session.user, "Guest")
		self.assertFalse(frappe.db.exists("Sessions", {"user": user}))

	def test_an_expired_password_gets_the_reset_link_only_after_the_passkey(self):
		"""The password alone never yields a reset link for a passkey holder: the second factor
		comes first, and then the link replaces the session."""
		user, core_user = self._user(), self._user()
		auth = self._enroll(user)
		sendmail = self._expire_password(user, core_user)
		core = self._core_answer(core_user, sendmail)

		resp, binder = self._leg1(user, PWD)
		self.assertEqual(resp["verification"]["method"], "Passkey")
		self.assertNotIn("redirect_to", resp)
		self.assertNotEqual(resp.get("message"), "Password Reset")
		self.assertFalse(frappe.db.get_value("User", user, "reset_password_key"))
		sendmail.assert_not_called()

		credential = self._assert(auth, resp["verification"]["options"], sign_count=7)
		self._leg2(resp["tmp_id"], credential, binder)
		self._assert_reset_link_and_no_session(user, sendmail, core)

	def test_an_expired_password_on_the_plain_arm_gets_the_reset_link(self):
		user, core_user = self._user(), self._user()  # no passkey, no 2FA role
		sendmail = self._expire_password(user, core_user)
		core = self._core_answer(core_user, sendmail)
		self._leg1(user, PWD)
		self._assert_reset_link_and_no_session(user, sendmail, core)

	def test_the_reset_answer_follows_what_core_login_does_not_its_version(self):
		"""A core login that returns the link and one that emails it each get their own answer from
		the app, on any Frappe version."""
		users = [self._user() for _n in range(4)]
		sendmail = self._expire_password(*users)
		self.addCleanup(auth_hooks._is_reset_link_emailed.cache_clear)
		for core_login, (user, core_user) in zip(
			(_login_returning_the_reset_link, _login_emailing_the_reset_link),
			(users[:2], users[2:]),
			strict=True,
		):
			with self.subTest(core_login.__name__), patch.object(LoginManager, "login", core_login):
				auth_hooks._is_reset_link_emailed.cache_clear()
				core = self._core_answer(core_user, sendmail)
				self._leg1(user, PWD)
				self._assert_reset_link_and_no_session(user, sendmail, core)

	def test_the_reset_answer_matches_core_when_its_source_cannot_be_read(self):
		"""A Frappe deployed without its source files (``inspect.getsource`` raises): the app reads
		core's compiled login instead, answers as core's own login does, and never errors."""
		cases = [
			(None, OSError),
			(None, TypeError),
			(_login_returning_the_reset_link, OSError),
			(_login_emailing_the_reset_link, OSError),
		]
		users = [self._user() for _n in range(2 * len(cases))]
		sendmail = self._expire_password(*users)
		self.addCleanup(auth_hooks._is_reset_link_emailed.cache_clear)
		for (core_login, error), user, core_user in zip(cases, users[::2], users[1::2], strict=True):
			stand_in = patch.object(LoginManager, "login", core_login) if core_login else nullcontext()
			name = core_login.__name__ if core_login else "core login"
			with self.subTest(name, error=error.__name__), stand_in:
				auth_hooks._is_reset_link_emailed.cache_clear()
				core = self._core_answer(core_user, sendmail)
				with patch.object(auth_hooks.inspect, "getsource", side_effect=error):
					self._leg1(user, PWD)
				self._assert_reset_link_and_no_session(user, sendmail, core)

	def test_core_login_never_starts_a_reset_for_a_passkey_holder(self):
		"""The site's own Frappe login, given only the password of a passkey holder whose password
		expired, refuses with the veto's message: no reset key, link or email, so no reset can
		complete. A passkey-less user still gets core's reset."""
		user, core_user = self._user(), self._user()
		self._enroll(user)
		sendmail = self._expire_password(user, core_user)
		for core_login in (None, _login_returning_the_reset_link, _login_emailing_the_reset_link):
			name = core_login.__name__ if core_login else "core login"
			for path, cmd in (
				("/api/method/login", None),
				("/api/method/login", "frappe.ping"),
				("/", "login"),
			):
				stand_in = patch.object(LoginManager, "login", core_login) if core_login else nullcontext()
				with self.subTest(name, path=path, cmd=cmd), stand_in:
					self._core_answer(core_user, sendmail)
					assert_no_reset_from_the_password(
						self,
						user,
						sendmail,
						"This account requires a passkey after the password.",
						path=path,
						cmd=cmd,
					)

	def test_another_endpoint_running_core_login_starts_no_reset_for_a_passkey_holder(self):
		"""Another app's sign-in endpoint that runs the request's ``LoginManager.login()``, given only the
		password of a passkey holder whose password expired, is refused with the veto's message, from a
		guest and from another user's session or API key: no reset key, link or email."""
		user, other = self._user(), self._user()
		self._enroll(user)
		sendmail = self._expire_password(user)
		callers = {
			"guest": None,
			"another user's session": _session_cookie(other),
			"another user's API key": _api_key_header(other),
		}
		for core_login in (None, _login_returning_the_reset_link, _login_emailing_the_reset_link):
			name = core_login.__name__ if core_login else "core login"
			for caller, headers in callers.items():
				stand_in = patch.object(LoginManager, "login", core_login) if core_login else nullcontext()
				with self.subTest(name, caller=caller), stand_in:
					frappe.db.set_value("User", user, "reset_password_key", "")
					sendmail.reset_mock()
					_resumed_request(
						"/api/method/myapp.api.sign_in",
						headers=headers,
						cmd="myapp.api.sign_in",
						usr=user,
						pwd=PWD,
					)
					with self.assertRaisesRegex(
						frappe.AuthenticationError, "This account requires a passkey after the password."
					):
						frappe.local.login_manager.login()
					self.assertNotIn("redirect_to", frappe.local.response)
					self.assertFalse(frappe.db.get_value("User", user, "reset_password_key"))
					sendmail.assert_not_called()

	def test_a_reset_no_password_sign_in_starts_still_writes_its_key(self):
		"""For a passkey holder: Forgot Password from a guest or the user's own session, a System
		Manager's reset of that user or of their own account (by session or API key), and server code
		in the user's request that resets their password as Administrator. Sign-up writes its new
		user's key even were a passkey required of every user."""
		from frappe.core.doctype.user import user as user_module

		user, admin = self._user(), self._user()
		frappe.get_doc("User", admin).add_roles("System Manager")
		self._enroll(user)
		self._enroll(admin, seed="admin")
		self.addCleanup((sendmail := patch("frappe.sendmail", return_value=None)).stop)
		sendmail.start()
		cases = (
			("Forgot Password, guest", None, user, False),
			("Forgot Password, signed in", _session_cookie(user), user, False),
			("System Manager resets another user", _session_cookie(admin), user, False),
			("System Manager resets their own", _session_cookie(admin), admin, False),
			("System Manager's API key, their own", _api_key_header(admin), admin, False),
			("as Administrator in the user's request", _session_cookie(user), user, True),
		)
		for name, headers, target, as_administrator in cases:
			with self.subTest(name):
				frappe.db.set_value("User", target, "reset_password_key", "")
				method = "frappe.core.doctype.user.user.reset_password"
				_resumed_request(f"/api/method/{method}", headers=headers, cmd=method, user=target)
				if as_administrator:
					frappe.set_user("Administrator")
				user_module.reset_password(user=target)
				self.assertTrue(frappe.db.get_value("User", target, "reset_password_key"))
		email = f"passkey-test-{frappe.generate_hash(length=8)}@example.com"
		_resumed_request("/api/method/frappe.core.doctype.user.user.sign_up")
		with (
			patch.object(user_module, "is_signup_disabled", return_value=False),
			patch.object(auth_hooks, "get_password_login_restrictions", return_value={"second_factor"}),
		):
			user_module.sign_up(email, "Passkey Test", "")
		self.assertTrue(frappe.db.get_value("User", email, "reset_password_key"))

	# ======================================================================
	# a failed leg-2 passkey feeds core's LoginAttemptTracker
	# ======================================================================

	def test_failed_second_factor_feeds_login_attempt_tracker(self):
		"""A wrong leg-2 passkey feeds core's LoginAttemptTracker for the resolved
		(leg-1) user, exactly as a bad password would — without leaking user
		existence (the wire stays the re-arm 401)."""
		from frappe.auth import get_login_attempt_tracker

		user = self._user()
		auth = self._enroll(user)
		# core's public reset (a property deleter before Frappe develop, a cache delete after)
		get_login_attempt_tracker(user, raise_locked_exception=False).add_success_attempt()

		resp, binder = self._leg1(user, PWD)
		sid = resp["tmp_id"]
		for _n in range(2):
			bad = auth.assertion(challenge_b64=frappe.generate_hash(), rp_id=RP_ID, origin=ORIGIN)
			with self.assertRaises(CeremonyExpired):
				self._leg2(sid, bad, binder)
			sid = frappe.local.response.get("state_id")
			self.assertTrue(sid)

		fresh = get_login_attempt_tracker(user, raise_locked_exception=False)
		self.assertEqual(int(fresh.login_failed_count or 0), 2)

	def test_rp_change_prevents_retry_and_session_for_bad_and_good_assertions(self):
		for valid in (False, True):
			with self.subTest(valid=valid):
				frappe.set_user("Administrator")
				arrange_settings(self, passkey_rp_id=RP_ID)
				user = self._user()
				auth = self._enroll(user, seed=str(valid))
				response, binder = self._leg1(user, PWD)
				credential = self._assert(auth, response["verification"]["options"])
				if not valid:
					credential["response"]["signature"] = b64url(b"invalid")
				arrange_settings(self, passkey_rp_id="changed.example.com")
				with patch.object(passkey, "_mint_session") as mint, self.assertRaises(CeremonyExpired):
					self._leg2(response["tmp_id"], credential, binder)
				mint.assert_not_called()
				self.assertNotIn("state_id", frappe.local.response)
				self.assertNotIn("verification", frappe.local.response)

	def test_stale_only_password_leg_uses_plain_or_core_otp(self):
		for otp in (False, True):
			with self.subTest(otp=otp):
				frappe.set_user("Administrator")
				user = self._user(otp_capable=otp)
				self._enroll(user, seed=str(otp))
				frappe.db.set_value("WebAuthn Credential", {"user": user}, "rp_id", "old.example.com")
				response, _ = self._leg1(user, PWD)
				if otp:
					self.assertNotEqual(response["verification"]["method"], "Passkey")
				else:
					self.assertEqual(frappe.session.user, user)
					self.assertNotIn("verification", response)

	def test_off_begin_login_has_no_cookie_or_error_log(self):
		arrange_settings(self, passkey_origins="", passkey_app_origins="")
		self._request("/api/method/passkeys.passkey.begin_login")
		with (
			patch.dict(frappe.conf, {"host_name": "https://outside.test"}),
			patch.object(frappe, "log_error") as log,
		):
			self.assertEqual(
				passkey.begin_login(),
				{"enabled": False, "modes": {"first_factor": False, "second_factor": False}},
			)
		log.assert_not_called()
		self.assertNotIn(state.BINDER_COOKIE, frappe.local.cookie_manager.cookies)

	def test_login_page_render_carries_the_mode_flags_begin_login_answers(self):
		"""The /login render carries begin_login's mode flags, so the second-factor prompt never
		waits on a rate-limited guest call; without an operational RP the page ships no bundle."""
		from passkeys.shims import login_page

		context = frappe._dict(path="login", boot=frappe._dict())
		login_page.website_context(context)
		expected = {"enabled": True, "modes": {"first_factor": False, "second_factor": True}}
		self.assertEqual(context.boot.get("passkeys_login"), expected)
		self.assertIn("passkey_login.bundle.js", context.web_include_js)
		self._request("/api/method/passkeys.passkey.begin_login")
		self.assertEqual(passkey.begin_login(), expected)

		context = frappe._dict(path="login", boot=frappe._dict())
		with patch("passkeys.policy.get_site_rp_id", return_value=None):
			login_page.website_context(context)
		self.assertNotIn("passkeys_login", context.boot)
		self.assertNotIn("web_include_js", context)

	def test_second_factor_rechecks_rp_after_successful_assertion(self):
		user = self._user()
		auth = self._enroll(user)
		response, binder = self._leg1(user, PWD)
		credential = self._assert(auth, response["verification"]["options"])
		reauthenticate = passkey._reauthenticate_before_mint

		def change_after_reauthentication(record):
			reauthenticate(record)
			# Straight to the database, cache untouched: the mint re-reads the RP from there.
			frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")

		with (
			patch.object(passkey, "_reauthenticate_before_mint", side_effect=change_after_reauthentication),
			patch.object(passkey, "_mint_session") as mint,
			self.assertRaises(CeremonyExpired),
		):
			self._leg2(response["tmp_id"], credential, binder)
		mint.assert_not_called()
		self.assertNotIn("state_id", frappe.local.response)
		self.assertNotIn("verification", frappe.local.response)
