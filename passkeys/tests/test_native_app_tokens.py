# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""A native app's OAuth bearer token may manage its own user's passkeys only when
``passkey_allow_native_app_tokens`` is on. Each request is authenticated through core's own
``validate_auth``; ceremonies and the sudo window bind to the token, not a session."""

import frappe
from frappe.auth import CookieManager, LoginManager, validate_auth
from frappe.utils import add_to_date, now_datetime, set_request

from passkeys import confirm, session, state
from passkeys.api import credentials, registration
from passkeys.errors import (
	BrowserSessionRequired,
	CeremonyExpired,
	CeremonyFailed,
	PasskeyConfirmationRequired,
)
from passkeys.tests.compat import IntegrationTestCase, flush_settings_cache
from passkeys.tests.factories import make_credential, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url_decode

RP_ID = "example.com"
ORIGIN = "https://example.com"
ANDROID_ORIGIN = "android:apk-key-hash:i785YGGJMKRF89cJHnsbBQ-K_a8k6_HrLj0TiAn8eVk"
SETTINGS = {
	"passkey_rp_id": RP_ID,
	"passkey_origins": ORIGIN,
	"passkey_app_origins": ANDROID_ORIGIN,
	"login_with_passkey": 1,
	"passkey_as_second_factor": 0,
	"passkey_allow_first_enrollment_on_external_login": 1,
	session.NATIVE_APP_SETTING: 1,
}


class NativeAppTokenTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		snapshot = frappe.db.get_singles_dict("Passkey Settings")
		self.addCleanup(flush_settings_cache)
		for field in SETTINGS:
			self.addCleanup(frappe.db.set_single_value, "Passkey Settings", field, snapshot.get(field))
		self._set_settings(**SETTINGS)
		self.addCleanup(frappe.set_user, "Administrator")
		self.user = make_user()
		self.client = self._make_client()
		self.token = self._make_token(self.user)
		self.seed = frappe.generate_hash(length=10)

	# -- fixtures -----------------------------------------------------------

	def _set_settings(self, **values):
		for field, value in values.items():
			frappe.db.set_single_value("Passkey Settings", field, value)
		flush_settings_cache()

	def _make_client(self) -> str:
		client = frappe.get_doc(
			{
				"doctype": "OAuth Client",
				"app_name": "Passkeys native app test",
				"default_redirect_uri": "http://localhost",
				"redirect_uris": "http://localhost",
				"grant_type": "Authorization Code",
				"response_type": "Code",
				"scopes": "all openid",
				"skip_authorization": 1,
			}
		).insert(ignore_permissions=True)
		return client.name

	def _make_token(self, user: str, **overrides) -> str:
		access_token = frappe.generate_hash()
		frappe.get_doc(
			{
				"doctype": "OAuth Bearer Token",
				"access_token": access_token,
				"client": self.client,
				"user": user,
				"scopes": "all openid",
				"expires_in": 3600,
				"status": "Active",
				**overrides,
			}
		).insert(ignore_permissions=True)
		return access_token

	def _as_bearer(self, token: str | None = None) -> None:
		"""Authenticate this request exactly as core does for ``Authorization: Bearer``."""
		frappe.set_user("Guest")
		set_request(
			method="POST",
			path="/api/method/passkeys.probe",
			headers=[("Authorization", f"Bearer {token or self.token}")],
		)
		frappe.local.cookie_manager = CookieManager()
		frappe.local.form_dict = frappe._dict()
		frappe.local.response = frappe._dict()
		frappe.local.login_manager = LoginManager.__new__(LoginManager)
		frappe.local.login_manager.user = "Guest"
		try:
			validate_auth()
		finally:
			del frappe.local.login_manager
		self.assertFalse(session.is_browser_session())

	def _register(self, origin: str = ORIGIN, seed: str = "primary") -> tuple:
		begun = registration.begin_registration()
		auth = SoftAuthenticator(seed=f"{seed}-{self.seed}")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=origin, credprops_rk=True
		)
		result = registration.verify_registration(begun["state_id"], credential)
		auth.user_handle = b64url_decode(
			frappe.db.get_value("WebAuthn User Handle", {"user": self.user}, "handle")
		)
		return result, auth

	def _confirm(self, auth, *, sign_count: int = 1, uv: bool = True) -> dict:
		begun = confirm.begin_confirmation(session.MANAGE_ACTION)
		assertion = auth.assertion(
			challenge_b64=begun["options"]["challenge"],
			rp_id=RP_ID,
			origin=ORIGIN,
			sign_count=sign_count,
			uv=uv,
		)
		return confirm.verify_confirmation(begun["state_id"], assertion)

	# -- success ------------------------------------------------------------

	def test_token_enrolls_first_passkey_then_lists_and_renames_it(self):
		self._as_bearer()
		result, _auth = self._register(origin=ANDROID_ORIGIN)
		row = frappe.db.get_value(
			"WebAuthn Credential", result["name"], ["user", "uv_initialized"], as_dict=True
		)
		self.assertEqual(row.user, self.user)
		self.assertEqual(row.uv_initialized, 1)
		self.assertTrue(
			frappe.db.exists("Activity Log", {"user": self.user, "subject": ["like", "%native app token%"]})
		)

		listed = credentials.list_credentials()["credentials"]
		self.assertEqual([item["name"] for item in listed], [result["name"]])
		renamed = credentials.rename_credential(result["name"], "Work phone")
		self.assertEqual(renamed["label"], "Work phone")

	def test_more_passkeys_and_removal_need_a_passkey_confirmation_over_the_token(self):
		self._as_bearer()
		first, auth = self._register()

		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration()
		self.assertEqual(frappe.local.response["methods"], ["passkey"])
		with self.assertRaises(PasskeyConfirmationRequired):
			credentials.delete_credential(first["name"])
		self.assertEqual(frappe.local.response["methods"], ["passkey"])

		self.assertEqual(self._confirm(auth), {"seeded": True})
		self.assertEqual(session.get_caller_window(session.require_caller())["seeded_by"], "passkey")
		second, _second_auth = self._register(seed="second")
		self.assertEqual(credentials.delete_credential(first["name"]), {"deleted": first["name"]})
		self.assertTrue(frappe.db.exists("WebAuthn Credential", second["name"]))

	# -- refusals -----------------------------------------------------------

	def test_setting_off_refuses_every_token_call(self):
		name = make_credential(self.user).name
		self._set_settings(**{session.NATIVE_APP_SETTING: 0})
		calls = {
			"begin_registration": registration.begin_registration,
			"verify_registration": lambda: registration.verify_registration("state", {"id": "x"}),
			"list_credentials": credentials.list_credentials,
			"rename_credential": lambda: credentials.rename_credential(name, "renamed"),
			"delete_credential": lambda: credentials.delete_credential(name),
			"begin_confirmation": lambda: confirm.begin_confirmation(session.MANAGE_ACTION),
			"verify_confirmation": lambda: confirm.verify_confirmation("state", {"id": "x"}),
		}
		for endpoint, call in calls.items():
			with self.subTest(endpoint=endpoint):
				self._as_bearer()
				with self.assertRaises(BrowserSessionRequired):
					call()
		self.assertTrue(frappe.db.exists("WebAuthn Credential", name))

	def test_api_key_and_dead_bearer_tokens_stay_refused(self):
		revoked = self._make_token(self.user, status="Revoked")
		expired = self._make_token(self.user, expiration_time=add_to_date(now_datetime(), seconds=-1))
		for token in (revoked, expired):
			with self.subTest(token=token):
				frappe.set_user(self.user)  # core rejects a dead token; bind the user as an auth hook might
				set_request(method="POST", path="/", headers=[("Authorization", f"Bearer {token}")])
				with self.assertRaises(BrowserSessionRequired):
					credentials.list_credentials()

		frappe.set_user(self.user)
		set_request(method="POST", path="/", headers=[("Authorization", "token key:secret")])
		with self.assertRaises(BrowserSessionRequired):
			credentials.list_credentials()

	def test_another_users_token_is_not_this_users_token(self):
		other_token = self._make_token(make_user())
		frappe.set_user(self.user)
		set_request(method="POST", path="/", headers=[("Authorization", f"Bearer {other_token}")])
		with self.assertRaises(BrowserSessionRequired):
			credentials.list_credentials()

	def test_foreign_credential_is_not_found(self):
		foreign = make_credential(make_user()).name
		self._as_bearer()
		self._register()
		with self.assertRaises(frappe.DoesNotExistError):
			credentials.rename_credential(foreign, "mine now")
		session.set_caller_window(session.require_caller(), "passkey")
		with self.assertRaises(frappe.DoesNotExistError):
			credentials.delete_credential(foreign)
		self.assertTrue(frappe.db.exists("WebAuthn Credential", foreign))

	def test_token_confirms_only_the_management_action(self):
		self._as_bearer()
		with self.assertRaises(BrowserSessionRequired):
			confirm.begin_confirmation("tests.native.refund", params={"amount": 1})

	def test_ceremony_and_window_are_bound_to_the_token(self):
		self._as_bearer()
		first, auth = self._register()
		self._confirm(auth)
		begun = registration.begin_registration()

		self._as_bearer(self._make_token(self.user))
		with self.assertRaises(PasskeyConfirmationRequired):
			credentials.delete_credential(first["name"])
		credential = SoftAuthenticator(seed=f"other-{self.seed}").registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, credprops_rk=True
		)
		with self.assertRaises(CeremonyFailed):
			registration.verify_registration(begun["state_id"], credential)

	def test_browser_session_cannot_finish_a_token_ceremony(self):
		self._as_bearer()
		begun = registration.begin_registration()
		sign_in(self.user)
		state.set_sudo_window(frappe.session.sid, {"user": self.user, "seeded_by": "password"}, ttl=600)
		credential = SoftAuthenticator(seed=f"browser-{self.seed}").registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, credprops_rk=True
		)
		with self.assertRaises(CeremonyFailed):
			registration.verify_registration(begun["state_id"], credential)

	def test_replayed_confirmation_is_refused(self):
		self._as_bearer()
		_first, auth = self._register()
		begun = confirm.begin_confirmation(session.MANAGE_ACTION)
		assertion = auth.assertion(challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN)
		confirm.verify_confirmation(begun["state_id"], assertion)
		with self.assertRaises(CeremonyExpired):
			confirm.verify_confirmation(begun["state_id"], assertion)

	def test_expired_confirmation_is_refused(self):
		self._as_bearer()
		_first, auth = self._register()
		begun = confirm.begin_confirmation(session.MANAGE_ACTION)
		frappe.cache.delete(frappe.cache.make_key(state.CEREMONY_PREFIX + begun["state_id"]))
		assertion = auth.assertion(challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN)
		with self.assertRaises(CeremonyExpired):
			confirm.verify_confirmation(begun["state_id"], assertion)
		self.assertIsNone(session.get_caller_window(session.require_caller()))

	def test_confirmation_without_user_verification_is_refused(self):
		self._as_bearer()
		_first, auth = self._register()
		with self.assertRaises(CeremonyFailed):
			self._confirm(auth, uv=False)
		self.assertIsNone(session.get_caller_window(session.require_caller()))

	def test_browser_confirmation_still_returns_a_grant(self):
		sign_in(self.user)
		state.set_sudo_window(frappe.session.sid, {"user": self.user, "seeded_by": "password"}, ttl=600)
		set_request(method="POST", path="/api/method/passkeys.probe")
		_first, auth = self._register()
		result = self._confirm(auth)
		self.assertTrue(result["grant"])
		self.assertTrue(session.has_management_sudo(self.user))
