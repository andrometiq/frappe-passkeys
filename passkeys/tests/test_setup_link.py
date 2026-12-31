# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""One-time setup links: only a System Manager's fresh passkey confirmation creates one; it adds
exactly one passkey to its user's account, once, within 30 minutes, and never signs anyone in."""

import json
from unittest.mock import patch

import frappe
from frappe.auth import CookieManager
from frappe.utils import set_request

from passkeys import auth_hooks, notifications, passkey, session, state
from passkeys.api import setup_link
from passkeys.errors import CeremonyExpired, CeremonyFailed, PasskeyConfirmationRequired
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	activity_log_count,
	arrange_settings,
	enforce_only_for,
	flush_settings_cache,
	present_grant,
)
from passkeys.tests.factories import make_credential, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url_decode

ACTION = "passkeys.create_setup_link"


class SetupLinkTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		arrange_settings(
			self,
			login_with_passkey=1,
			passkey_as_second_factor=0,
			passkey_only_system_managers=1,
			passkey_only_notify_address="owner@example.com",
		)
		self.addCleanup(frappe.set_user, "Administrator")
		self.manager = make_user(self, roles=["System Manager"])
		self.user = make_user(self, roles=["System Manager"])
		self.lost = make_credential(self.user)
		self.sendmail = patch("frappe.sendmail").start()
		self.addCleanup(patch.stopall)

	# -- fixtures -----------------------------------------------------------

	def _create(self, user=None, *, by=None, method="passkey") -> str:
		user = user or self.user
		sign_in(by or self.manager)
		set_request(method="POST", path="/api/method/passkeys.api.setup_link.create_setup_link")
		grant = session.mint_action_grant(
			frappe.session.user, ACTION, session.payload_hash({"user": user}), method=method
		)
		present_grant(grant)
		with enforce_only_for():
			link = setup_link.create_setup_link(user=user)
		self.assertEqual(link["minutes"], 30)
		self.assertTrue(link["url"].startswith("https://example.com/passkey-setup#"), link["url"])
		return link["url"].partition("#")[2]

	def _open(self):
		"""A guest browser on the page, its binder cookie kept between the two calls."""
		frappe.set_user("Guest")
		set_request(method="POST", path="/api/method/passkeys.api.setup_link.begin_setup")
		frappe.local.request_ip = f"2001:db8:{frappe.generate_hash(length=4)}::1"
		frappe.local.response = frappe._dict()
		frappe.local.cookie_manager = CookieManager()

	def _begin(self, token) -> dict:
		self._open()
		begun = setup_link.begin_setup(token)
		binder = frappe.local.cookie_manager.cookies[state.BINDER_COOKIE]["value"]
		set_request(
			method="POST",
			path="/api/method/passkeys.api.setup_link.verify_setup",
			headers={"Cookie": f"{state.BINDER_COOKIE}={binder}"},
		)
		return begun

	def _attest(self, begun, **kw) -> dict:
		self.auth = SoftAuthenticator(seed=frappe.generate_hash())
		return self.auth.registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id="example.com",
			origin="https://example.com",
			credprops_rk=True,
			**kw,
		)

	def _use(self, token):
		begun = self._begin(token)
		return setup_link.verify_setup(token, begun["state_id"], self._attest(begun))

	def _passkeys(self, user=None) -> int:
		return frappe.db.count("WebAuthn Credential", {"user": user or self.user})

	def _events(self, event) -> int:
		return activity_log_count({"user": self.user, "content": f"passkeys:{event}"})

	# -- the way through ----------------------------------------------------

	def test_the_link_adds_a_passkey_that_signs_in_and_gives_no_session(self):
		token = self._create()
		self.assertEqual(self._use(token), {"user": self.user})
		self.assertEqual(self._passkeys(), 2)
		self.assertEqual(frappe.session.user, "Guest")
		self.assertEqual(frappe.db.count("Sessions", {"user": self.user}), 0)

		self.auth.user_handle = b64url_decode(
			frappe.db.get_value("WebAuthn User Handle", {"user": self.user}, "handle")
		)
		self._open()
		begun = passkey.begin_login()
		binder = frappe.local.cookie_manager.cookies[state.BINDER_COOKIE]["value"]
		set_request(
			method="POST",
			path="/api/method/passkeys.passkey.verify_login",
			headers={"Cookie": f"{state.BINDER_COOKIE}={binder}"},
		)
		self.addCleanup(frappe.local.flags.pop, "passkey_login", None)
		passkey.verify_login(
			begun["state_id"],
			self.auth.assertion(
				challenge_b64=begun["options"]["challenge"], rp_id="example.com", origin="https://example.com"
			),
		)
		self.assertEqual(frappe.session.user, self.user)

	def test_opening_the_page_does_not_use_the_link_up(self):
		token = self._create()
		self._begin(token)
		self._begin(token)
		self._use(token)
		self.assertEqual(self._passkeys(), 2)

	def test_the_password_stays_refused_until_the_link_is_used(self):
		"""The lost passkey still counts, so the link doesn't open the password path."""
		self._create()
		self.assertIn("passkey_only", auth_hooks.get_password_login_restrictions(self.user))

	def test_created_and_used_are_recorded_and_told(self):
		token = self._create()
		self.assertEqual(self._events(notifications.RISK_SETUP_LINK_CREATED), 1)
		mails = [call.kwargs for call in self.sendmail.call_args_list]
		self.assertEqual([mail["recipients"] for mail in mails], [[self.user], ["owner@example.com"]])
		self.assertFalse([mail for mail in mails if token in mail["message"]])

		self.sendmail.reset_mock()
		self._use(token)
		self.assertEqual(self._events(notifications.RISK_SETUP_LINK_USED), 1)
		recipients = [call.kwargs["recipients"] for call in self.sendmail.call_args_list]
		self.assertEqual(recipients, [[self.user], [self.manager], ["owner@example.com"]])

	# -- refused: the link --------------------------------------------------

	def test_a_used_link_is_refused(self):
		token = self._create()
		self._use(token)
		with self.assertRaises(CeremonyExpired):
			self._begin(token)
		self.assertEqual(self._passkeys(), 2)

	def test_two_browsers_with_one_link_add_one_passkey(self):
		token = self._create()
		first, second = self._begin(token), self._begin(token)
		setup_link.verify_setup(token, second["state_id"], self._attest(second))
		binder_free = patch("passkeys.state.binder_matches", return_value=True)
		with binder_free, self.assertRaises(CeremonyExpired):
			setup_link.verify_setup(token, first["state_id"], self._attest(first))
		self.assertEqual(self._passkeys(), 2)

	def test_an_earlier_link_dies_when_a_later_one_is_used(self):
		first, second = self._create(), self._create()
		self._use(second)
		with self.assertRaises(CeremonyExpired):
			self._begin(first)

	def test_an_expired_or_unknown_link_is_refused(self):
		token = self._create()
		key = frappe.cache.make_key(state.SETUP_LINK_PREFIX + state.setup_link_hash(token))
		self.assertLessEqual(frappe.cache.ttl(key), 30 * 60)
		self.assertGreater(frappe.cache.ttl(key), 29 * 60)
		begun = self._begin(token)
		frappe.cache.delete(key)  # Redis drops the key when its time is up
		with self.assertRaises(CeremonyExpired):
			setup_link.verify_setup(token, begun["state_id"], self._attest(begun))
		for bad in (token, "", None, {"$ne": 1}, "x" * 56):
			with self.subTest(token=bad), self.assertRaises(CeremonyExpired):
				self._begin(bad)
		self.assertEqual(self._passkeys(), 1)

	def test_a_disabled_user_is_refused(self):
		token = self._create()
		frappe.db.set_value("User", self.user, "enabled", 0)
		with self.assertRaises(CeremonyExpired):
			self._begin(token)

	def test_someone_else_signed_in_is_refused_and_the_link_survives(self):
		token = self._create()
		begun = self._begin(token)
		sign_in(self.manager)
		with self.assertRaises(CeremonyFailed):
			setup_link.begin_setup(token)
		frappe.set_user("Guest")
		setup_link.verify_setup(token, begun["state_id"], self._attest(begun))
		self.assertEqual(self._passkeys(self.manager), 0)
		self.assertEqual(self._passkeys(), 2)

	def test_the_ceremony_belongs_to_one_link_and_one_browser(self):
		token, other = self._create(), self._create(make_user(self))
		begun = self._begin(token)
		with self.assertRaises(CeremonyFailed):
			setup_link.verify_setup(other, begun["state_id"], self._attest(begun))
		begun = self._begin(token)
		set_request(method="POST", path="/api/method/passkeys.api.setup_link.verify_setup")
		with self.assertRaises(CeremonyFailed):
			setup_link.verify_setup(token, begun["state_id"], self._attest(begun))
		self.assertEqual(self._passkeys(), 1)

	def test_a_passkey_without_user_verification_is_refused_and_the_link_survives(self):
		token = self._create()
		begun = self._begin(token)
		self.assertEqual(begun["options"]["authenticatorSelection"]["userVerification"], "required")
		with self.assertRaises(CeremonyFailed):
			setup_link.verify_setup(token, begun["state_id"], self._attest(begun, uv=False))
		self._use(token)

	def test_the_link_opens_no_other_ceremony(self):
		from passkeys.api import registration

		token = self._create()
		begun = self._begin(token)
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration(begun["state_id"], json.dumps(self._attest(begun)))
		self.assertEqual(self._passkeys(), 1)

	# -- refused: creating one ----------------------------------------------

	def test_creating_needs_a_fresh_passkey_confirmation(self):
		sign_in(self.manager)
		set_request(method="POST", path="/api/method/passkeys.api.setup_link.create_setup_link")
		session.set_window(self.manager, "passkey")  # a recent sign-in alone is not enough
		with self.assertRaises(PasskeyConfirmationRequired):
			setup_link.create_setup_link(user=self.user)
		with self.assertRaises(PasskeyConfirmationRequired):
			self._create(method="password")

	def test_only_a_system_manager_creates_one(self):
		with self.assertRaises(frappe.PermissionError):
			self._create(by=make_user(self))

	def test_no_link_for_administrator_guest_or_a_disabled_user(self):
		disabled = make_user(self, enabled=0)
		for user in ("Administrator", "Guest", disabled, "nobody@example.com"):
			with self.subTest(user=user), self.assertRaises(frappe.ValidationError):
				self._create(user)

	def test_no_link_while_passkeys_are_off(self):
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 0)
		flush_settings_cache()
		with self.assertRaises(CeremonyFailed):
			self._create()
