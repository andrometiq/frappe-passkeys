# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""``get_page_state``: what ``passkey_embed.js`` loads on a page this app doesn't render follows
the server's own verdict, and a page nobody needs to be asked on loads nothing."""

from unittest.mock import patch

import frappe
from frappe.utils import set_request

from passkeys import passkey
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	arrange_settings,
	clear_enforced_roles,
	flush_settings_cache,
)
from passkeys.tests.factories import make_credential, make_user, sign_in

NOTHING = {"js": [], "css": [], "boot": None}


class PageStateTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		arrange_settings(
			self,
			login_with_passkey=1,
			passkey_as_second_factor=0,
			passkey_enforce_scope="No one",
			passkey_enforce_privileged_always=1,
			passkey_enforce_after=None,
			passkey_enforce_grace_logins=3,
			passkey_everyone_else="Off",
			passkey_nudge_max_prompts=3,
			passkey_nudge_cooldown_days=30,
		)
		clear_enforced_roles(self)
		self.addCleanup(frappe.set_user, "Administrator")
		# The server suite may run without built assets.
		assets = patch.object(passkey, "bundled_asset", side_effect=lambda name: f"/assets/passkeys/{name}")
		assets.start()
		self.addCleanup(assets.stop)

	def _get(self, user="Guest", **settings) -> dict:
		if settings:
			frappe.db.set_single_value("Passkey Settings", settings)
			flush_settings_cache()
		if user == "Guest":
			frappe.set_user(user)
		else:
			sign_in(user)
		set_request(method="GET", path="/api/method/passkeys.passkey.get_page_state")
		frappe.local.request_ip = "198.51.100.4"
		return passkey.get_page_state()

	def _names(self, state) -> list[str]:
		return [url.rpartition("/")[2].partition(".")[0] for url in state["js"]]

	def test_a_guest_gets_the_button_only_while_passkeys_sign_in(self):
		state = self._get()
		self.assertEqual(self._names(state), ["passkey_common", "passkey_headless", "passkey_embed"])
		self.assertIsNone(state["boot"])
		self.assertEqual(self._get(login_with_passkey=0), NOTHING)

	def test_a_covered_user_without_a_passkey_gets_the_reminder_and_the_verdict(self):
		state = self._get(make_user(self, roles=["System Manager"]))
		self.assertIn("passkey_portal", self._names(state))
		enforcement = state["boot"]["passkeys"]["enforcement"]
		self.assertTrue(enforcement["in_scope"])
		self.assertEqual(enforcement["grace_remaining"], 3)
		self.assertTrue(state["boot"]["csrf_token"])

	def test_a_covered_user_with_a_passkey_gets_nothing(self):
		user = make_user(self, roles=["System Manager"])
		make_credential(user)
		self.assertEqual(self._get(user), NOTHING)

	def test_everybody_else_follows_the_everyone_else_setting(self):
		user = make_user(self)
		self.assertEqual(self._get(user), NOTHING)
		state = self._get(user, passkey_everyone_else="Nudge")
		self.assertTrue(state["boot"]["passkeys"]["nudge_state"]["eligible"])

	def test_a_token_request_gets_nothing(self):
		user = make_user(self, roles=["System Manager"])
		frappe.set_user(user)  # sid = user name, as core binds an API key
		set_request(method="GET", path="/api/method/passkeys.passkey.get_page_state")
		self.assertEqual(passkey.get_page_state(), NOTHING)
