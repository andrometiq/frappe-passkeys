# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Exercise committed-state cleanup through unittest's actual class lifecycle."""

import unittest
from unittest.mock import patch

import frappe

from passkeys.tests import committed_state
from passkeys.tests.compat import (
	IntegrationTestCase,
	arrange_settings,
	clear_enforced_roles,
	keep_settings,
)
from passkeys.tests.factories import make_credential, make_handle, make_user


class CommittedSettingsTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.baseline = committed_state.capture()
		self.addCleanup(committed_state.restore, self.baseline, self.id())

	def run_classes(self, *classes, errors=0):
		result = unittest.TestResult()
		unittest.TestSuite(cls("runTest") for cls in classes).run(result)
		self.assertEqual(len(result.errors), errors, result.errors)
		self.assertFalse(result.failures, result.failures)
		frappe.db.rollback()
		self.assertEqual(committed_state.capture(), self.baseline)
		return result

	def test_committed_fixtures_and_unrelated_pending_write(self):
		pending = "passkey-uncommitted-regression"
		created = []

		def clean_pending():
			frappe.db.rollback()
			frappe.db.delete("DefaultValue", {"parent": pending})
			frappe.db.commit()

		self.addCleanup(clean_pending)

		class Fixture(IntegrationTestCase):
			def runTest(self):
				user = make_user()
				created.append(user)
				make_credential(user)
				make_handle(user)
				for parent in ("__passkeys", "__2fa"):
					frappe.get_doc({"doctype": "DefaultValue", "parent": parent, "defkey": user}).db_insert()
				frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example")
				frappe.db.commit()
				frappe.get_doc({"doctype": "DefaultValue", "parent": pending, "defkey": pending}).db_insert()

		self.run_classes(Fixture)
		self.assertFalse(frappe.db.exists("DefaultValue", {"parent": pending}))
		self.assertFalse(frappe.db.exists("Deleted Document", {"deleted_name": ["in", created]}))

	def test_actual_system_settings_save_and_successive_classes(self):
		original = frappe.get_system_settings("language")
		baseline = self.baseline

		class Writer(IntegrationTestCase):
			def runTest(self):
				settings = frappe.get_doc("System Settings")
				settings.language = "fr" if original != "fr" else "en"
				settings.time_zone = "UTC"
				settings.save(ignore_permissions=True)
				frappe.db.commit()
				frappe.clear_cache()
				self.assertEqual(frappe.get_system_settings("language"), settings.language)

		class Reader(IntegrationTestCase):
			def runTest(self):
				self.assertEqual(frappe.get_system_settings("language"), original)
				self.assertEqual(committed_state.capture(), baseline)

		self.run_classes(Writer, Reader)
		self.assertEqual(frappe.get_system_settings("language"), original)

	def test_raw_absent_empty_null_and_children(self):
		frappe.db.delete("Singles", {"doctype": "Passkey Settings"})
		committed_state.restore_rows(
			"Singles",
			{"doctype": "Passkey Settings"},
			[
				{"doctype": "Passkey Settings", "field": "passkey_rp_id", "value": ""},
				{"doctype": "Passkey Settings", "field": "passkey_origins", "value": None},
			],
		)
		frappe.get_doc(
			{
				"doctype": "Passkey Enforcement Role",
				"parent": "Passkey Settings",
				"parenttype": "Passkey Settings",
				"parentfield": "passkey_enforce_roles",
				"role": "System Manager",
				"idx": 7,
			}
		).db_insert()
		frappe.db.commit()
		self.baseline = committed_state.capture()

		class Fixture(IntegrationTestCase):
			def runTest(self):
				frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 1)
				frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example")
				frappe.db.delete("Passkey Enforcement Role", {"parent": "Passkey Settings"})
				frappe.db.commit()

		self.run_classes(Fixture)

	def test_failures_do_not_skip_finalizer(self):
		for stage in ("setUpClass", "setUp", "tearDown", "tearDownClass", "cleanup", "class_cleanup"):
			with self.subTest(stage=stage):

				def fail():
					raise RuntimeError("intentional lifecycle failure")

				class Fixture(IntegrationTestCase):
					@classmethod
					def setUpClass(cls):
						super().setUpClass()
						frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example")
						frappe.db.commit()
						if stage == "class_cleanup":
							cls.addClassCleanup(fail)
						if stage == "setUpClass":
							fail()

					def setUp(self):
						super().setUp()
						if stage == "cleanup":
							self.addCleanup(fail)
						if stage == "setUp":
							fail()

					def runTest(self):
						pass

					def tearDown(self):
						super().tearDown()
						if stage == "tearDown":
							fail()

					@classmethod
					def tearDownClass(cls):
						super().tearDownClass()
						if stage == "tearDownClass":
							fail()

				self.run_classes(Fixture, errors=1)

	def test_finalizer_error_surfaces_and_clears_cache(self):
		class Fixture(IntegrationTestCase):
			def runTest(self):
				frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example")
				frappe.db.commit()

		with patch.object(committed_state, "restore_rows", side_effect=RuntimeError("restore failed")):
			with patch.object(frappe, "clear_cache", wraps=frappe.clear_cache) as clear:
				result = unittest.TestResult()
				unittest.TestSuite([Fixture("runTest")]).run(result)
				self.assertEqual(len(result.errors), 1, result.errors)
				self.assertIn("restore failed", result.errors[0][1])
				clear.assert_called()


class TestHelperCleanupTest(IntegrationTestCase):
	"""The per-test arrangers put back exactly what they changed, without committing."""

	def test_arranged_settings_put_back_their_exact_rows(self):
		fields = ("passkey_rp_id", "passkey_max_per_user")
		keep_settings(self, *fields)
		keep_settings(self, "disable_user_pass_login", doctype="System Settings")
		clear_enforced_roles(self)
		frappe.db.delete("Singles", {"doctype": "Passkey Settings", "field": "passkey_rp_id"})
		frappe.db.set_single_value("Passkey Settings", "passkey_max_per_user", 4)
		frappe.get_doc(
			{
				"doctype": "Passkey Enforcement Role",
				"parent": "Passkey Settings",
				"parenttype": "Passkey Settings",
				"parentfield": "passkey_enforce_roles",
				"role": "System Manager",
				"idx": 3,
			}
		).db_insert()

		scopes = (
			("Singles", {"doctype": "Passkey Settings", "field": ["in", list(fields)]}),
			("Singles", {"doctype": "System Settings", "field": "disable_user_pass_login"}),
			("Passkey Enforcement Role", {"parent": "Passkey Settings"}),
		)

		def rows():
			return [
				committed_state.serialized(
					frappe.db.get_values(
						doctype,
						filters,
						"*",
						as_dict=True,
						order_by="field" if doctype == "Singles" else "name",
					)
				)
				for doctype, filters in scopes
			]

		before = rows()
		original_disable = frappe.get_system_settings("disable_user_pass_login")

		inner = unittest.TestCase()
		arrange_settings(inner, passkey_rp_id="other.example", passkey_max_per_user=7)
		arrange_settings(inner, passkey_max_per_user=9)
		arrange_settings(inner, doctype="System Settings", disable_user_pass_login=int(not original_disable))
		clear_enforced_roles(inner)
		self.assertEqual(frappe.get_cached_doc("Passkey Settings").passkey_max_per_user, 9)
		self.assertEqual(frappe.get_cached_doc("Passkey Settings").passkey_rp_id, "other.example")
		self.assertEqual(frappe.get_system_settings("disable_user_pass_login"), int(not original_disable))
		self.assertFalse(frappe.db.exists("Passkey Enforcement Role", {"parent": "Passkey Settings"}))

		inner.doCleanups()
		self.assertEqual(rows(), before)
		self.assertFalse(
			frappe.db.exists("Singles", {"doctype": "Passkey Settings", "field": "passkey_rp_id"})
		)
		self.assertEqual(frappe.get_cached_doc("Passkey Settings").passkey_max_per_user, 4)
		self.assertEqual(frappe.get_system_settings("disable_user_pass_login"), original_disable)

	def test_a_test_user_and_its_defaults_are_removed_after_the_test(self):
		inner = unittest.TestCase()
		user = make_user(inner, password="Secret_passw0rd_9x!")
		for parent, defkey in (("__passkeys", f"{user}_passkey_nudge"), ("__2fa", f"{user}_otplogin")):
			frappe.get_doc(
				{"doctype": "DefaultValue", "parent": parent, "defkey": defkey, "defvalue": "1"}
			).db_insert()

		inner.doCleanups()
		self.assertFalse(frappe.db.exists("User", user))
		self.assertFalse(frappe.db.exists("DefaultValue", {"defkey": ["like", f"{user}%"]}))
