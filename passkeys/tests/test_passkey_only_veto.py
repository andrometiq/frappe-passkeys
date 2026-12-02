# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""``passkey_only_login`` on_login veto battery.

The veto (``auth_hooks.on_login_veto``) is exactly what ``run_trigger("on_login")``
calls — ``on_login_veto(login_manager=self)`` — before ``make_session``, so these
tests drive the function directly with a controlled session/flag context (the
faithful reproduction of the hook's runtime state) and assert both the block and
every exemption. One test pins the hook is actually wired; one drives the
disable-guard that prevents lockout; one demonstrates the out-of-band recovery
escape."""

import inspect
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import frappe
from frappe.auth import LoginManager
from frappe.utils import add_days, add_to_date, now_datetime, set_request, today

from passkeys import auth_hooks
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	arrange_settings,
	bust_system_settings_cache,
	flush_settings_cache,
)
from passkeys.tests.factories import make_credential, make_handle, make_user
from passkeys.tests.test_second_factor import (
	PWD,
	_login_returning_the_reset_link,
	assert_no_reset_from_the_password,
)


class _LM:
	"""Minimal stand-in for the LoginManager the hook receives — the veto only
	reads ``.user`` (core sets it via ``login_as`` before ``post_login``)."""

	def __init__(self, user):
		self.user = user


class PasskeyOnlyVetoTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self._mode_snapshot = (
			frappe.db.get_single_value("Passkey Settings", "login_with_passkey"),
			frappe.db.get_single_value("Passkey Settings", "passkey_as_second_factor"),
		)
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 1)
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 0)
		flush_settings_cache()
		set_request(method="POST", path="/api/method/login")
		self.addCleanup(frappe.set_user, "Administrator")
		self.addCleanup(self._clear_flags)

	def tearDown(self):
		# The framework has NO per-test rollback (isolation is per-class, and only for
		# UNCOMMITTED rows). A leg here can leave a COMMITTED passkey_only handle — a
		# mid-test role/permission write commits, making the row durable past the class
		# rollback. Force-sweep the passkey_only rows this battery creates (incl. the
		# Administrator handle) and commit, so a stray passkey_only row can never leak into
		# a later module's last-login-method guard (which lists it and refuses the save).
		super().tearDown()
		frappe.set_user("Administrator")
		frappe.db.sql("delete from `tabWebAuthn Credential` where user like 'passkey-test-%%'")
		frappe.db.sql("delete from `tabWebAuthn User Handle` where user like 'passkey-test-%%'")
		frappe.db.delete("WebAuthn Credential", {"user": "Administrator"})
		frappe.db.delete("WebAuthn User Handle", {"user": "Administrator"})
		for user in frappe.get_all("User", filters={"email": ["like", "passkey-test-%"]}, pluck="name"):
			delete_fixture("User", user, force=1, ignore_permissions=True, delete_permanently=True)
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", self._mode_snapshot[0] or 0)
		frappe.db.set_single_value(
			"Passkey Settings", "passkey_as_second_factor", self._mode_snapshot[1] or 0
		)
		flush_settings_cache()
		frappe.db.commit()  # must survive past the (per-class) rollback

	def _clear_flags(self):
		if getattr(frappe.local, "flags", None) is not None:
			frappe.local.flags.pop("passkey_login", None)

	def _user(self, *, passkey_only=False) -> str:
		user = make_user(self)
		make_credential(user)
		make_handle(user, passkey_only_login=1 if passkey_only else 0)
		return user

	def _guest_context(self):
		"""Every genuine first-factor login runs with a Guest session at hook time."""
		frappe.set_user("Guest")
		self._clear_flags()

	# ---- the block --------------------------------------------------------

	def test_password_login_blocked_for_passkey_only_user(self):
		user = self._user(passkey_only=True)
		self._guest_context()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(user))

	def test_email_link_and_social_are_blocked_too(self):
		# email-link / social reach on_login as a Guest session with NO
		# passkey_login flag — indistinguishable from password here, all blocked.
		user = self._user(passkey_only=True)
		self._guest_context()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(user))

	def test_core_login_never_starts_a_reset_for_a_passkey_only_user(self):
		"""The password alone of a Passkey-only user whose password expired gets the veto's message
		from the site's Frappe login, and no reset key, link or email."""
		user = make_user(self, password=PWD)
		make_credential(user)
		make_handle(user, passkey_only_login=1)
		arrange_settings(self, doctype="System Settings", force_user_to_reset_password=1)
		frappe.db.set_value("User", user, "last_password_reset_date", add_days(today(), -10))
		with (
			patch("frappe.sendmail") as sendmail,
			patch.object(LoginManager, "login", _login_returning_the_reset_link),
		):
			assert_no_reset_from_the_password(
				self, user, sendmail, "This account signs in with a passkey. Please use your passkey"
			)

	def test_oauth_password_grant_token_insert_refuses_passkey_only_user(self):
		self._assert_oauth_token_insert(self._user(passkey_only=True), "password", refused=True)

	def test_oauth_password_grant_token_insert_allows_unrestricted_user(self):
		self._assert_oauth_token_insert(self._user(), "password", refused=False)

	def test_oauth_authorization_code_token_insert_allows_passkey_only_user(self):
		self._assert_oauth_token_insert(self._user(passkey_only=True), "authorization_code", refused=False)

	def test_oauth_password_grant_token_insert_refuses_site_disabled_passwords(self):
		self._assert_oauth_token_insert(self._user(), "password", refused=True, site_disabled=1)

	def test_oauth_authorization_code_token_insert_allows_site_disabled_passwords(self):
		self._assert_oauth_token_insert(self._user(), "authorization_code", refused=False, site_disabled=1)

	def test_oauth_password_grant_token_insert_refuses_enrolled_second_factor_user(self):
		user = self._user()
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 1)
		flush_settings_cache()
		self._assert_oauth_token_insert(user, "password", refused=True)

	def test_oauth_password_grant_uses_body_despite_merged_form_override(self):
		self._assert_oauth_token_insert(
			self._user(passkey_only=True), "authorization_code", refused=True, body_grant="password"
		)

	def _assert_oauth_token_insert(self, user, grant_type, *, refused, site_disabled=0, body_grant=None):
		"""Exercise the token hook without touching pre-existing bearer tokens."""
		original = frappe.db.get_single_value("System Settings", "disable_user_pass_login")
		request, form = getattr(frappe.local, "request", None), frappe.local.form_dict
		token = frappe.generate_hash(length=32)
		before = set(frappe.get_all("OAuth Bearer Token", filters={"user": user}, pluck="name"))
		inserted = None
		try:
			frappe.db.set_single_value("System Settings", "disable_user_pass_login", site_disabled)
			bust_system_settings_cache()
			self._guest_context()
			set_request(
				method="POST",
				path="/api/method/frappe.integrations.oauth2.get_token",
				data={"grant_type": body_grant} if body_grant else {},
			)
			frappe.local.form_dict = frappe._dict(grant_type=grant_type)
			doc = frappe.get_doc(
				{
					"doctype": "OAuth Bearer Token",
					"user": user,
					"access_token": token,
					"expires_in": 3600,
					"expiration_time": add_to_date(now_datetime(), seconds=3600),
				}
			)
			if refused:
				with self.assertRaises(frappe.AuthenticationError):
					doc.insert(ignore_permissions=True)
					inserted = doc.name
				self.assertEqual(
					set(frappe.get_all("OAuth Bearer Token", filters={"user": user}, pluck="name")),
					before,
				)
			else:
				doc.insert(ignore_permissions=True)
				inserted = doc.name
				self.assertTrue(frappe.db.exists("OAuth Bearer Token", inserted))
		finally:
			if inserted is not None:
				frappe.db.delete("OAuth Bearer Token", {"name": inserted})
			frappe.db.set_single_value("System Settings", "disable_user_pass_login", original)
			bust_system_settings_cache()
			frappe.local.request, frappe.local.form_dict = request, form
		self.assertEqual(
			set(frappe.get_all("OAuth Bearer Token", filters={"user": user}, pluck="name")), before
		)

	# ---- exemptions -------------------------------------------------------

	def test_a_password_reset_completes_but_signs_the_passkey_only_user_in_as_guest(self):
		"""Core's reset sets the password and then logs the user in: the password changes, no
		session is minted, and the user signs in again with their passkey."""
		from frappe.auth import CookieManager, LoginManager
		from frappe.core.doctype.user.user import update_password as complete_password_reset
		from frappe.utils.password import check_password

		user = self._user(passkey_only=True)
		method = "frappe.core.doctype.user.user.update_password"
		set_request(method="POST", path=f"/api/method/{method}")
		link = frappe.get_doc("User", user)._reset_password(send_email=False, password_expired=True)
		key = parse_qs(urlparse(link).query)["key"][0]
		frappe.local.form_dict = frappe._dict(cmd=method, key=key)
		frappe.local.cookie_manager = CookieManager()
		frappe.local.login_manager = LoginManager()
		self._guest_context()  # the reset page is a Guest request
		new_password = "Reset_passw0rd_4z!"

		complete_password_reset(new_password, key=key)

		self.assertEqual(frappe.local.login_manager.user, "Guest")
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(check_password(user, new_password), user)
		self.assertFalse(frappe.db.get_value("User", user, "reset_password_key"))
		set_request(method="POST", path="/api/method/login")
		frappe.local.form_dict = frappe._dict()
		with self.assertRaises(frappe.AuthenticationError):  # the new password doesn't sign in either
			auth_hooks.on_login_veto(login_manager=_LM(user))

	def test_non_passkey_only_user_passes(self):
		user = self._user(passkey_only=False)
		self._guest_context()
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))

	def test_passwordless_passkey_login_passes(self):
		user = self._user(passkey_only=True)
		self._guest_context()
		# the app's passkey legs set this flag before login_as
		frappe.local.flags.passkey_login = True
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))

	def test_core_impersonation_routes_exempt_cross_user_login(self):
		victim = self._user(passkey_only=True)
		frappe.set_user("Administrator")
		self._clear_flags()
		method = "frappe.core.doctype.user.user.impersonate"
		for path in (
			f"/api/method/{method}",
			f"/api/v1/method/{method}",
			f"/api/v2/method/{method}",
		):
			with self.subTest(path=path):
				set_request(method="POST", path=path)
				frappe.local.form_dict = frappe._dict()
				self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(victim)))

	def test_explicit_core_impersonation_cmd_exempts_cross_user_login(self):
		victim = self._user(passkey_only=True)
		frappe.set_user("Administrator")
		self._clear_flags()
		method = "frappe.core.doctype.user.user.impersonate"
		set_request(method="POST", path=f"/api/method/{method}")
		frappe.local.form_dict = frappe._dict(cmd=method)
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(victim)))

	def test_administrator_is_exempt(self):
		# never lock the site owner out through this veto (core-2FA parity): even a
		# genuinely flagged Administrator logs in with a password.
		cred = make_credential("Administrator")  # satisfies the handle ≥1 floor
		make_handle("Administrator", passkey_only_login=1)
		# Teardown must not be subject to the last-login-method guard: deleting the
		# last enabled credential of a passkey-only (or disable_user_pass_login)
		# account is correctly refused by on_trash, and that account state can leak
		# in from another test on some Frappe versions. Tear down with raw db.delete,
		# which bypasses the on_trash hook exactly as the User-delete cascade does.
		self.addCleanup(lambda: frappe.db.delete("WebAuthn Credential", {"name": cred.name}))
		self.addCleanup(lambda: frappe.db.delete("WebAuthn User Handle", {"user": "Administrator"}))
		self._guest_context()
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM("Administrator")))

	def test_guest_target_is_a_noop(self):
		self._guest_context()
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM("Guest")))

	# ---- resumed-session takeover (SEC-1) ---------------------------------

	def test_resumed_attacker_session_cannot_bypass_veto(self):
		"""SEC-1 regression: ``login_via_key``/OAuth run on a RESUMED session, so
		``frappe.session.user`` at on_login time is the COOKIE HOLDER — an
		attacker's own throwaway session redeeming a passkey_only victim's
		one-time email key must still be vetoed (a bare non-Guest exemption was
		full account takeover)."""
		victim = self._user(passkey_only=True)
		attacker = self._user(passkey_only=False)
		frappe.set_user(attacker)  # the resumed-session state login_via_key leaves
		self._clear_flags()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_same_user_reauth_is_still_exempt(self):
		user = self._user(passkey_only=True)
		frappe.set_user(user)  # already authenticated as themselves
		self._clear_flags()
		set_request(method="POST", path="/an/arbitrary/non-rpc/path")
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))

	def test_impersonation_path_with_diverting_cmd_is_vetoed(self):
		victim = self._user(passkey_only=True)
		attacker = self._user(passkey_only=False)
		frappe.set_user(attacker)
		self._clear_flags()
		method = "frappe.core.doctype.user.user.impersonate"
		for path in (
			f"/api/method/{method}",
			f"/api/v1/method/{method}",
			f"/api/v2/method/{method}",
		):
			with self.subTest(path=path):
				set_request(method="POST", path=path)
				frappe.local.form_dict = frappe._dict(cmd="frappe.www.login.login_via_key")
				with self.assertRaises(frappe.AuthenticationError):
					auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_system_manager_session_on_non_impersonation_route_is_vetoed(self):
		victim = self._user(passkey_only=True)
		manager = self._user(passkey_only=False)
		frappe.get_doc("User", manager).add_roles("System Manager")
		frappe.set_user(manager)
		self._clear_flags()
		set_request(method="POST", path="/api/method/frappe.www.login.login_via_key")
		frappe.local.form_dict = frappe._dict()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_missing_request_path_is_vetoed(self):
		victim = self._user(passkey_only=True)
		frappe.set_user("Administrator")
		self._clear_flags()
		frappe.local.request.path = None
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_missing_request_is_vetoed(self):
		victim = self._user(passkey_only=True)
		frappe.set_user("Administrator")
		self._clear_flags()
		frappe.local.request = None
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_impersonation_cmd_whitespace_variant_is_vetoed(self):
		victim = self._user(passkey_only=True)
		frappe.set_user("Administrator")
		self._clear_flags()
		method = "frappe.core.doctype.user.user.impersonate"
		set_request(method="POST", path=f"/api/method/{method}")
		frappe.local.form_dict = frappe._dict(cmd=f" {method}")
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(victim))

	def test_core_method_matcher_requires_route_and_dispatch_consistency(self):
		method = "frappe.core.doctype.user.user.impersonate"
		for path in (
			f"/api/method/{method}",
			f"/api/v1/method/{method}",
			f"/api/v2/method/{method}",
		):
			with self.subTest(path=path, cmd="absent"):
				set_request(method="POST", path=path)
				frappe.local.form_dict = frappe._dict()
				self.assertTrue(auth_hooks._request_is_core_method(method))
			with self.subTest(path=path, cmd=method):
				frappe.local.form_dict = frappe._dict(cmd=method)
				self.assertTrue(auth_hooks._request_is_core_method(method))
			with self.subTest(path=path, cmd="frappe.www.login.login_via_key"):
				frappe.local.form_dict = frappe._dict(cmd="frappe.www.login.login_via_key")
				self.assertFalse(auth_hooks._request_is_core_method(method))
		frappe.local.request.path = None
		self.assertFalse(auth_hooks._request_is_core_method(method))

	def test_flagged_passkey_login_passes_over_a_resumed_foreign_session(self):
		# the app's own passkey legs (flag set before login_as) still pass
		# when a different user's session is being resumed on the same browser.
		victim = self._user(passkey_only=True)
		other = self._user(passkey_only=False)
		frappe.set_user(other)
		frappe.local.flags.passkey_login = True
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(victim)))

	# ---- wiring -----------------------------------------------------------

	def test_veto_is_wired_on_the_on_login_hook(self):
		from frappe.core.doctype.user.user import User

		self.assertIn("passkeys.auth_hooks.on_login_veto", frappe.get_hooks("on_login"))
		self.assertIn(
			"passkeys.auth_hooks.guard_reset_key_on_password_login",
			frappe.get_hooks("doc_events")["User"]["before_change"],
		)
		# The guard runs on ``before_change``, which ``db_set`` fires and ``frappe.db.set_value`` doesn't.
		source = "".join(inspect.getsource(User._reset_password).split())
		self.assertIn('self.db_set("reset_password_key"', source)

	# ---- no lockout: the disable-guard -------------------------------

	def test_disable_guard_blocks_removing_the_last_passkey_mode(self):
		user = self._user(passkey_only=True)
		# The refused save writes nothing, so there is nothing to restore. A restore cleanup
		# would run after tearDown's commit and leak this test's mode-on value to later modules.
		settings = frappe.get_doc("Passkey Settings")
		settings.login_with_passkey = 0
		settings.passkey_as_second_factor = 0
		with self.assertRaises(frappe.ValidationError):
			settings.save(ignore_permissions=True)
		self.assertIn(
			user, frappe.get_all("WebAuthn User Handle", filters={"passkey_only_login": 1}, pluck="user")
		)

	# ---- recovery escape --------------------------------------------------

	def test_recovery_by_clearing_the_flag_restores_login(self):
		user = self._user(passkey_only=True)
		self._guest_context()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(user))
		# out-of-band recovery: a System Manager clears the per-user flag on the
		# WebAuthn User Handle row — a normal login then passes the veto.
		frappe.set_user("Administrator")
		handle = frappe.db.get_value("WebAuthn User Handle", {"user": user})
		frappe.db.set_value("WebAuthn User Handle", handle, "passkey_only_login", 0)
		self._guest_context()
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))

	def test_stale_only_lifts_both_vetoes_and_oauth_but_mixed_still_refuses(self):
		user = self._user(passkey_only=True)
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 1)
		flush_settings_cache()
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "rp_id", "old.example.com")
		self._guest_context()
		self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))
		self._assert_oauth_token_insert(user, "password", refused=False)
		self._assert_oauth_token_insert(user, "password", refused=True, site_disabled=1)
		frappe.set_user("Administrator")
		make_credential(user)
		self._guest_context()
		with self.assertRaises(frappe.AuthenticationError):
			auth_hooks.on_login_veto(login_manager=_LM(user))
		self._assert_oauth_token_insert(user, "password", refused=True)

	def test_origin_spoofs_never_change_veto_or_oauth_policy(self):
		from unittest.mock import patch

		user = self._user(passkey_only=True)
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 1)
		flush_settings_cache()
		for usable in (True, False):
			frappe.db.set_value(
				"WebAuthn Credential", {"user": user}, "rp_id", "example.com" if usable else "old.example.com"
			)
			for header in ("Host", "Origin", "X-Forwarded-Host", "X-Forwarded-Proto"):
				for parameter in ("host_name", "rp_id", "cmd"):
					with self.subTest(usable=usable, header=header, parameter=parameter):
						self._guest_context()
						set_request(
							method="POST", path="/api/method/login", headers={header: "attacker.test"}
						)
						frappe.local.form_dict = frappe._dict(
							{parameter: "attacker.test", "grant_type": "password"}
						)
						with patch.object(frappe, "get_system_settings", return_value=0):
							self.assertEqual(
								auth_hooks.get_password_login_restrictions(user),
								{"passkey_only", "second_factor"} if usable else set(),
							)
							for invoke in (
								lambda: auth_hooks.on_login_veto(login_manager=_LM(user)),
								lambda: auth_hooks.guard_oauth_password_grant(frappe._dict(user=user)),
							):
								if usable:
									with self.assertRaises(frappe.AuthenticationError):
										invoke()
								else:
									self.assertIsNone(invoke())

	def test_off_lifts_restrictions_but_app_only_keeps_them(self):
		from unittest.mock import patch

		user = self._user(passkey_only=True)
		original = frappe.db.get_single_value("Passkey Settings", "passkey_app_origins")
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", "passkey_app_origins", original)
		frappe.db.set_single_value(
			"Passkey Settings",
			{"passkey_as_second_factor": 1, "passkey_origins": "", "passkey_app_origins": ""},
		)
		flush_settings_cache()
		with patch.dict(frappe.conf, {"host_name": "https://outside.test"}):
			self._guest_context()
			self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM(user)))
			self._assert_oauth_token_insert(user, "password", refused=False)
			frappe.db.set_single_value(
				"Passkey Settings", "passkey_app_origins", "android:apk-key-hash:" + "a" * 43
			)
			flush_settings_cache()
			with self.assertRaises(frappe.AuthenticationError):
				auth_hooks.on_login_veto(login_manager=_LM(user))
			self._assert_oauth_token_insert(user, "password", refused=True)

	def test_administrator_stale_only_lifts_second_factor_without_changing_exemption(self):
		from passkeys.tests.committed_state import restore_rows

		existing_token = frappe.get_doc(
			{
				"doctype": "OAuth Bearer Token",
				"user": "Administrator",
				"access_token": frappe.generate_hash(length=32),
				"expires_in": 3600,
				"expiration_time": add_to_date(now_datetime(), seconds=3600),
			}
		).insert(ignore_permissions=True)
		try:
			filters = {"user": "Administrator"}
			rows = frappe.db.get_values("WebAuthn Credential", filters, "*", as_dict=True)
			self.addCleanup(restore_rows, "WebAuthn Credential", filters, rows)
			frappe.db.delete("WebAuthn Credential", filters)
			make_credential("Administrator", rp_id="old.example.com")
			frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 1)
			flush_settings_cache()
			self._guest_context()
			self.assertIsNone(auth_hooks.on_login_veto(login_manager=_LM("Administrator")))
			self._assert_oauth_token_insert("Administrator", "password", refused=False)
			frappe.set_user("Administrator")
			make_credential("Administrator")
			self._guest_context()
			with self.assertRaises(frappe.AuthenticationError):
				auth_hooks.on_login_veto(login_manager=_LM("Administrator"))
			self._assert_oauth_token_insert("Administrator", "password", refused=True)
		finally:
			frappe.db.delete("OAuth Bearer Token", {"name": existing_token.name})
