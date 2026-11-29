# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Console-only enrollment-enforcement recovery."""

from contextlib import redirect_stdout
from io import StringIO

import frappe

from passkeys import recovery
from passkeys.tests.compat import IntegrationTestCase, PinnedSiteRp, arrange_settings


class DisableEnforcementRecoveryTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		arrange_settings(
			self,
			passkey_enforce_scope="All users",
			passkey_enforce_privileged_always=1,
			passkey_everyone_else="Off",
			passkey_enforce_grace_logins=7,
		)

	def test_clears_scope_and_privileged_and_preserves_other_settings(self):
		output = StringIO()
		with redirect_stdout(output):
			self.assertIsNone(recovery.disable_enforcement())
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_enforce_scope"), "No one")
		self.assertEqual(
			frappe.db.get_single_value("Passkey Settings", "passkey_enforce_privileged_always"), 0
		)
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_everyone_else"), "Off")
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_enforce_grace_logins"), 7)
		printed = output.getvalue()
		self.assertIn("No one", printed)
		self.assertIn("System Managers", printed)

		output = StringIO()
		with redirect_stdout(output):
			self.assertIsNone(recovery.disable_enforcement())
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_enforce_scope"), "No one")
		self.assertEqual(
			frappe.db.get_single_value("Passkey Settings", "passkey_enforce_privileged_always"), 0
		)
		self.assertIn("already disabled", output.getvalue())
