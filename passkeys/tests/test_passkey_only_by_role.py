# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""The passkey-only rule by role: a covered user with a usable passkey is refused on every sign-in
that isn't a passkey one, through core's own login code; everybody else signs in as before."""

from unittest.mock import patch

import frappe
from frappe.auth import CookieManager, LoginManager
from frappe.utils import set_request

from passkeys import auth_hooks, notifications
from passkeys.api import registration
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	activity_log_count,
	arrange_saveable_system_settings,
	arrange_settings,
	bust_system_settings_cache,
	clear_enforced_roles,
	flush_settings_cache,
)
from passkeys.tests.factories import make_credential, make_handle, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator

PWD = "Passkey_role_7x!"
ROLE = "Report Manager"
REFUSED = "This account signs in with a passkey"


class PasskeyOnlyByRoleTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		arrange_settings(
			self,
			login_with_passkey=1,
			passkey_as_second_factor=0,
			passkey_only_system_managers=0,
			passkey_only_notify_address=None,
			passkey_notify_on_change=0,
		)
		clear_enforced_roles(self)
		arrange_settings(
			self,
			"System Settings",
			disable_user_pass_login=0,
			enable_two_factor_auth=0,
			login_with_email_link=1,
		)
		self.addCleanup(frappe.set_user, "Administrator")
		self.addCleanup(frappe.local.flags.pop, "passkey_login", None)
		self.addCleanup(frappe.db.after_rollback.reset)

	# -- fixtures -----------------------------------------------------------

	def _cover(self, *roles, system_managers=0):
		frappe.db.set_single_value("Passkey Settings", "passkey_only_system_managers", system_managers)
		for role in roles:
			frappe.get_doc(
				{
					"doctype": "Passkey Enforcement Role",
					"parent": "Passkey Settings",
					"parenttype": "Passkey Settings",
					"parentfield": "passkey_only_roles",
					"role": role,
				}
			).db_insert()
		flush_settings_cache()

	def _user(self, *roles, passkey=True, **credential) -> str:
		user = make_user(self, password=PWD, roles=roles)
		if passkey:
			make_credential(user, **credential)
			make_handle(user)
		return user

	def _guest_request(self, path, **form):
		frappe.set_user("Guest")
		set_request(method="POST", path=path)
		self.ip = f"2001:db8::{frappe.generate_hash(length=4)}"  # its own rate-limit bucket
		frappe.local.request_ip = self.ip
		frappe.local.form_dict = frappe._dict(form)
		frappe.local.response = frappe._dict()
		frappe.local.cookie_manager = CookieManager()

	def _login_password(self, user):
		self._guest_request("/api/method/login", cmd="login", usr=user, pwd=PWD)
		LoginManager()

	def _login_core_otp(self, user):
		"""Core accepted the one-time code."""
		with (
			patch("frappe.auth.should_run_2fa", return_value=True),
			patch("frappe.auth.authenticate_for_2factor"),
			patch("frappe.auth.confirm_otp_token", return_value=True),
		):
			self._login_password(user)

	def _login_email_link(self, user):
		from frappe.www.login import login_via_key

		key = frappe.generate_hash()
		frappe.cache.set_value(f"one_time_login_key:{key}", user, expires_in_sec=60)
		self._guest_request("/api/method/frappe.www.login.login_via_key", key=key)
		frappe.local.login_manager = LoginManager()
		login_via_key(key)

	def _login_custom_page(self, user):
		"""What a custom one-time-code page, OAuth and social sign-in end in."""
		self._guest_request("/api/method/myapp.verify_otp")
		frappe.local.login_manager = LoginManager()
		frappe.local.login_manager.login_as(user)

	@property
	def _logins(self):
		return {
			"password": self._login_password,
			"core otp": self._login_core_otp,
			"email link": self._login_email_link,
			"login_as": self._login_custom_page,
		}

	def _assert_refused(self, user):
		for name, login in self._logins.items():
			with self.subTest(login=name):
				with self.assertRaisesRegex(frappe.AuthenticationError, REFUSED):
					login(user)
				self.assertEqual(frappe.db.count("Sessions", {"user": user}), 0)

	def _assert_signs_in(self, user):
		for name, login in self._logins.items():
			with self.subTest(login=name):
				login(user)
				self.assertEqual(frappe.session.user, user)

	# -- refused ------------------------------------------------------------

	def test_a_covered_role_with_a_passkey_is_refused_without_it(self):
		self._cover(ROLE)
		self._assert_refused(self._user(ROLE))

	def test_a_system_manager_with_a_passkey_is_refused_without_it(self):
		self._cover(system_managers=1)
		self._assert_refused(self._user("System Manager"))

	def test_a_role_added_later_counts_at_the_next_sign_in(self):
		self._cover(ROLE)
		user = self._user()
		self._assert_signs_in(user)
		frappe.set_user("Administrator")
		frappe.db.delete("Sessions", {"user": user})
		# A direct row, as a sync writes it: the cached roles don't know it yet.
		frappe.get_doc(
			{
				"doctype": "Has Role",
				"parent": user,
				"parenttype": "User",
				"parentfield": "roles",
				"role": ROLE,
			}
		).db_insert()
		self._assert_refused(user)

	def test_a_password_grant_and_a_password_confirmation_are_refused_too(self):
		from passkeys import confirm

		self._cover(ROLE)
		user = self._user(ROLE)
		self.assertIn("passkey_only", auth_hooks.get_password_login_restrictions(user))
		self.assertFalse(confirm._password_reauth_allowed(user))

	# -- allowed ------------------------------------------------------------

	def test_the_passkey_leg_signs_a_covered_user_in(self):
		self._cover(ROLE)
		user = self._user(ROLE)
		frappe.local.flags.passkey_login = True
		self._login_custom_page(user)
		self.assertEqual(frappe.session.user, user)

	def test_a_covered_user_without_a_passkey_signs_in_as_before(self):
		self._cover(ROLE, system_managers=1)
		self._assert_signs_in(self._user(ROLE, "System Manager", passkey=False))

	def test_disabled_and_other_site_passkeys_do_not_count(self):
		self._cover(ROLE)
		self._assert_signs_in(self._user(ROLE, enabled=0))
		self._assert_signs_in(self._user(ROLE, rp_id="old.example.org"))

	def test_a_user_without_the_role_chooses_freely(self):
		self._cover(ROLE, system_managers=1)
		self._assert_signs_in(self._user())

	def test_administrator_is_exempt(self):
		self._cover(ROLE, system_managers=1)
		credential = make_credential("Administrator")
		self.addCleanup(frappe.db.delete, "WebAuthn Credential", {"name": credential.name})
		self.assertFalse(auth_hooks.is_passkey_only_by_role("Administrator"))
		self._login_custom_page("Administrator")
		self.assertEqual(frappe.session.user, "Administrator")

	def test_the_defaults_change_nothing(self):
		meta = frappe.get_meta("Passkey Settings")
		self.assertEqual(meta.get_field("passkey_only_system_managers").default, "0")
		self.assertFalse(meta.get_field("passkey_only_roles").default)
		self._assert_signs_in(self._user(ROLE, "System Manager"))

	def test_no_login_mode_pauses_the_rule(self):
		"""A passkey can't sign anyone in then, so refusing the password would lock them out."""
		self._cover(ROLE)
		user = self._user(ROLE)
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 0)
		flush_settings_cache()
		self._assert_signs_in(user)

	# -- records and notices ------------------------------------------------

	def test_a_refusal_is_recorded_even_though_the_request_rolls_back(self):
		self._cover(ROLE)
		user = self._user(ROLE)
		event = {"user": user, "content": f"passkeys:{notifications.RISK_SIGN_IN_REFUSED}"}
		with patch.object(frappe.db, "after_rollback") as after_rollback:
			with self.assertRaises(frappe.AuthenticationError):
				self._login_password(user)
		rows = frappe.get_all("Activity Log", filters=event, fields=["name", "status", "ip_address"])
		self.assertEqual([(row.status, row.ip_address) for row in rows], [("Failed", self.ip)])
		frappe.delete_doc(
			"Activity Log", rows[0].name, force=1, ignore_permissions=True
		)  # the request's rollback
		with patch.object(frappe.db, "commit") as commit:
			after_rollback.add.call_args.args[0]()
		self.assertEqual(activity_log_count(event), 1)
		commit.assert_called_once()

	def test_the_first_passkey_tells_the_person_and_the_address_once(self):
		self._cover(ROLE)
		frappe.db.set_single_value("Passkey Settings", "passkey_only_notify_address", "owner@example.com")
		flush_settings_cache()
		covered, free = self._user(ROLE, passkey=False), self._user(passkey=False)
		with patch("frappe.sendmail") as sendmail:
			self._add_passkey(free, 0)
			sendmail.assert_not_called()
			self._add_passkey(covered, 1)
			recipients = [call.kwargs["recipients"] for call in sendmail.call_args_list]
			self.assertEqual(recipients, [[covered], ["owner@example.com"]])
			self._add_passkey(covered, 2)
			self.assertEqual(sendmail.call_count, 2)
		event = f"passkeys:{notifications.RISK_PASSKEY_ONLY_BY_ROLE_STARTED}"
		self.assertEqual(activity_log_count({"user": covered, "content": event}), 1)

	def _add_passkey(self, user, number):
		from passkeys import session

		sign_in(user)
		set_request(method="POST", path="/api/method/passkeys.api.registration.begin_registration")
		session.set_window(user, "password")
		begun = registration.begin_registration()
		attestation = SoftAuthenticator(seed=f"{user}-{number}").registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id="example.com",
			origin="https://example.com",
			credprops_rk=True,
		)
		registration.verify_registration(begun["state_id"], attestation)

	# -- settings -----------------------------------------------------------

	def test_saving_warns_about_roles_nobody_asks_for_a_passkey(self):
		arrange_saveable_system_settings(self)
		settings = frappe.get_doc("Passkey Settings")
		settings.update(
			{
				"passkey_only_system_managers": 1,
				"passkey_enforce_privileged_always": 1,
				"passkey_enforce_scope": "No one",
			}
		)
		settings.set("passkey_only_roles", [{"role": ROLE}])
		with patch("frappe.msgprint") as msgprint:
			settings._warn_passkey_only_roles_not_asked()
			self.assertIn(f"one: {ROLE}.", msgprint.call_args.args[0])
			msgprint.reset_mock()
			settings.passkey_enforce_scope = "Selected roles"
			settings.set("passkey_enforce_roles", [{"role": ROLE}])
			settings._warn_passkey_only_roles_not_asked()
			msgprint.assert_not_called()

	def tearDown(self):
		bust_system_settings_cache()
		super().tearDown()
