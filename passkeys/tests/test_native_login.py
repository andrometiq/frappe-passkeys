# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""The ``passkeys.api.native`` Python API: a discoverable passkey assertion returns the
verified user name without a session, through the real verifier, only while Login with
Passkey and native apps are both on."""

import frappe
from frappe.auth import CookieManager
from frappe.utils import set_request

from passkeys import auth_hooks, passkey, session, state
from passkeys.api import native, registration
from passkeys.errors import CeremonyExpired, UVSetupRequired
from passkeys.tests.compat import IntegrationTestCase, activity_log_count, flush_settings_cache
from passkeys.tests.factories import make_credential, make_handle, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url, b64url_decode

RP_ID = "example.com"
ORIGIN = "https://example.com"
ANDROID_ORIGIN = "android:apk-key-hash:i785YGGJMKRF89cJHnsbBQ-K_a8k6_HrLj0TiAn8eVk"
SETTINGS = {
	"passkey_rp_id": RP_ID,
	"passkey_origins": ORIGIN,
	"passkey_app_origins": ANDROID_ORIGIN,
	"login_with_passkey": 1,
	"passkey_as_second_factor": 0,
	"passkey_sign_count_hard_fail": 0,
	session.NATIVE_APP_SETTING: 1,
	"passkey_only_system_managers": 0,
}


class NativeLoginTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		snapshot = frappe.db.get_singles_dict("Passkey Settings")
		self.addCleanup(flush_settings_cache)
		for field in SETTINGS:
			self.addCleanup(frappe.db.set_single_value, "Passkey Settings", field, snapshot.get(field))
		self._set_settings(**SETTINGS)
		self.addCleanup(frappe.set_user, "Administrator")
		self.addCleanup(frappe.local.flags.pop, "passkeys_verified_user", None)
		self.ip = frappe.generate_hash(length=12)  # per-test rate-limit bucket
		self.user = make_user()
		self.auth, self.credential_name = self._enroll(self.user)
		self._guest_request()

	# -- fixtures -----------------------------------------------------------

	def _set_settings(self, **values):
		for field, value in values.items():
			frappe.db.set_single_value("Passkey Settings", field, value)
		flush_settings_cache()

	def _guest_request(self):
		frappe.set_user("Guest")
		set_request(method="POST", path="/api/method/myapp.passkey_login")
		frappe.local.request_ip = self.ip
		frappe.local.form_dict = frappe._dict()
		frappe.local.response = frappe._dict()

	def _enroll(self, user, uv=True) -> tuple:
		"""A discoverable credential through the real browser registration ceremony."""
		sign_in(user)
		state.set_sudo_window(frappe.session.sid, {"user": user, "seeded_by": "password"}, ttl=600)
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed=f"{user}-{self.ip}")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, uv=uv, credprops_rk=True
		)
		name = registration.verify_registration(begun["state_id"], credential)["name"]
		auth.user_handle = b64url_decode(
			frappe.db.get_value("WebAuthn User Handle", {"user": user}, "handle")
		)
		return auth, name

	def _assert(self, begun, *, auth=None, origin=ORIGIN, **kw) -> dict:
		return (auth or self.auth).assertion(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=origin, **kw
		)

	# -- success ------------------------------------------------------------

	def test_verified_assertion_returns_the_user_without_a_session(self):
		begun = native.begin_authentication()
		self.assertEqual(begun["options"]["allowCredentials"], [])
		self.assertEqual(
			native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=5)), self.user
		)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", self.credential_name, "sign_count"), 5)

	def test_a_login_as_for_the_verified_user_counts_as_a_passkey_sign_in(self):
		"""A web page that verifies through this API and then mints a session passes the passkey-only
		veto and gets a full window; another user in the same request does not."""
		make_credential(other := make_user(self))
		make_handle(other, passkey_only_login=1)
		frappe.db.set_value("WebAuthn User Handle", {"user": self.user}, "passkey_only_login", 1)
		begun = native.begin_authentication()
		native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=5))
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=frappe._dict(user=self.user)))
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=frappe._dict(user=other))
		sign_in(self.user)
		self.assertEqual(session._classify_login_method(), "passkey")

	def test_a_token_login_without_the_passkey_is_refused_for_a_passkey_only_user(self):
		frappe.db.set_value("WebAuthn User Handle", {"user": self.user}, "passkey_only_login", 1)
		self.addCleanup(frappe.db.after_rollback.reset)
		with self.assertRaises(frappe.AuthenticationError):
			native.require_passkey_sign_in(self.user)
		with self.assertRaises(frappe.PermissionError):
			native.require_passkey_sign_in(self.user, frappe.PermissionError)
		self.assertEqual(activity_log_count({"user": self.user, "content": "passkeys:sign_in_refused"}), 2)

		begun = native.begin_authentication()
		native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=5))
		native.require_passkey_sign_in(self.user)  # proved in this request

	def test_a_token_login_by_role_and_second_factor_and_everybody_else(self):
		self.addCleanup(frappe.db.after_rollback.reset)
		native.require_passkey_sign_in(self.user)  # a passkey, but free to choose
		self._set_settings(passkey_only_system_managers=1)
		native.require_passkey_sign_in(self.user)
		native.require_passkey_sign_in(make_user(self, roles=["System Manager"]))  # no passkey yet
		native.require_passkey_sign_in("Administrator")
		frappe.set_user("Administrator")
		frappe.get_doc("User", self.user).add_roles("System Manager")
		self._guest_request()
		with self.assertRaises(frappe.AuthenticationError):
			native.require_passkey_sign_in(self.user)
		self._set_settings(passkey_only_system_managers=0, passkey_as_second_factor=1)
		with self.assertRaises(frappe.AuthenticationError):
			native.require_passkey_sign_in(self.user)

	def test_android_origin_and_client_binding(self):
		begun = native.begin_authentication(client_binding="nonce-1")
		assertion = self._assert(begun, origin=ANDROID_ORIGIN)
		self.assertEqual(native.verify_authentication(begun["state_id"], assertion, "nonce-1"), self.user)

	def test_sign_count_regression_is_flagged_as_a_possible_clone(self):
		begun = native.begin_authentication()
		native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=5))
		begun = native.begin_authentication()
		self.assertEqual(
			native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=3)), self.user
		)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", self.credential_name, "flagged"), 1)

		self._set_settings(passkey_sign_count_hard_fail=1)
		begun = native.begin_authentication()
		with self.assertRaises(frappe.AuthenticationError):
			native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=4))

	# -- refusals -----------------------------------------------------------

	def test_setting_off_refuses_begin_and_verify(self):
		begun = native.begin_authentication()
		for field in (session.NATIVE_APP_SETTING, "login_with_passkey"):
			with self.subTest(field=field):
				self._set_settings(**{field: 0})
				with self.assertRaises(frappe.AuthenticationError):
					native.begin_authentication()
				self._set_settings(**{field: 1})
		self._set_settings(**{session.NATIVE_APP_SETTING: 0})
		with self.assertRaises(frappe.AuthenticationError):
			native.verify_authentication(begun["state_id"], self._assert(begun))

	def test_foreign_user_handle_is_refused(self):
		other = make_user()
		other_auth, _name = self._enroll(other)
		self._guest_request()
		begun = native.begin_authentication()
		assertion = self._assert(begun)
		assertion["response"]["userHandle"] = b64url(other_auth.user_handle)
		with self.assertRaises(frappe.AuthenticationError):
			native.verify_authentication(begun["state_id"], assertion)

	def test_replayed_challenge_and_counter_are_refused(self):
		begun = native.begin_authentication()
		assertion = self._assert(begun, sign_count=7)
		native.verify_authentication(begun["state_id"], assertion)
		with self.assertRaises(CeremonyExpired):
			native.verify_authentication(begun["state_id"], assertion)

		begun = native.begin_authentication()
		with self.assertRaises(frappe.AuthenticationError):
			native.verify_authentication(begun["state_id"], self._assert(begun, sign_count=7))

	def test_expired_challenge_is_refused(self):
		begun = native.begin_authentication()
		frappe.cache.delete(frappe.cache.make_key(state.CEREMONY_PREFIX + begun["state_id"]))
		with self.assertRaises(CeremonyExpired):
			native.verify_authentication(begun["state_id"], self._assert(begun))

	def test_missing_user_verification_is_refused(self):
		begun = native.begin_authentication()
		with self.assertRaises(frappe.AuthenticationError):
			native.verify_authentication(begun["state_id"], self._assert(begun, uv=False))

		auth, _name = self._enroll(make_user(), uv=False)
		self._guest_request()
		begun = native.begin_authentication()
		with self.assertRaises(UVSetupRequired):
			native.verify_authentication(begun["state_id"], self._assert(begun, auth=auth))

	def test_client_binding_must_match(self):
		for sent in (None, "other", ["nonce-1"]):
			with self.subTest(sent=sent):
				begun = native.begin_authentication(client_binding="nonce-1")
				with self.assertRaises(frappe.AuthenticationError):
					native.verify_authentication(begun["state_id"], self._assert(begun), sent)

	def test_verify_is_rate_limited_per_ip(self):
		for _attempt in range(10):
			with self.assertRaises(frappe.AuthenticationError):
				native.verify_authentication("unknown", {"response": {}})
		with self.assertRaises(frappe.RateLimitExceededError):
			native.verify_authentication("unknown", {"response": {}})

	def test_browser_and_native_ceremonies_do_not_cross(self):
		begun = native.begin_authentication()
		with self.assertRaises(CeremonyExpired):
			passkey.verify_login(begun["state_id"], self._assert(begun))

		self._guest_request()
		frappe.local.cookie_manager = CookieManager()
		browser = passkey.begin_login()
		with self.assertRaises(CeremonyExpired):
			native.verify_authentication(browser["state_id"], self._assert(browser))
