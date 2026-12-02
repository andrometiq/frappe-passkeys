# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Data patches listed in patches.txt."""

from contextlib import contextmanager
from unittest.mock import patch

import frappe
from frappe.utils import cint

from passkeys import boot
from passkeys.patches.v15_0 import clean_stored_labels as labels_patch
from passkeys.patches.v15_0 import clean_stored_last_used_ip as last_used_ip_patch
from passkeys.patches.v15_0 import clean_stored_transports as transports_patch
from passkeys.patches.v15_0 import map_old_enrollment_policy as policy_patch
from passkeys.patches.v15_0 import rename_first_enrollment_setting as rename_patch
from passkeys.patches.v15_0 import store_defaults_for_zero_limits as zero_limits_patch
from passkeys.tests.committed_state import SETTINGS_SCOPES, delete_fixture, restore_rows
from passkeys.tests.compat import IntegrationTestCase, flush_settings_cache
from passkeys.tests.factories import make_credential, make_user


@contextmanager
def past_the_write_cap():
	"""Put the next write past the site's per-transaction cap, with the commit stubbed so the
	test keeps its own rollback."""
	frappe.db.auto_commit_on_many_writes = 0  # as a patch run leaves it
	cap = frappe.db.transaction_writes
	with (
		patch.dict(frappe.local.conf, {"max_writes_per_transaction": cap}),
		patch.object(frappe.db, "MAX_WRITES_PER_TRANSACTION", cap),
		patch.object(frappe.db, "commit") as commit,
	):
		yield commit


class TestRenameFirstEnrollmentSetting(IntegrationTestCase):
	def setUp(self):
		self._value = frappe.db.get_single_value("Passkey Settings", rename_patch.NEW)

	def tearDown(self):
		self._delete(rename_patch.OLD)
		frappe.db.set_single_value("Passkey Settings", rename_patch.NEW, self._value)

	def _delete(self, field):
		frappe.db.sql("delete from `tabSingles` where doctype=%s and field=%s", ("Passkey Settings", field))

	def _rows(self, field):
		return frappe.db.sql(
			"select value from `tabSingles` where doctype=%s and field=%s",
			("Passkey Settings", field),
		)

	def test_old_choice_replaces_the_new_default(self):
		frappe.db.set_single_value("Passkey Settings", rename_patch.NEW, 1)
		self._delete(rename_patch.OLD)
		frappe.db.sql(
			"insert into `tabSingles` (doctype, field, value) values (%s, %s, %s)",
			("Passkey Settings", rename_patch.OLD, "0"),
		)
		rename_patch.execute()
		self.assertEqual(self._rows(rename_patch.OLD), ())
		self.assertEqual([row[0] for row in self._rows(rename_patch.NEW)], ["0"])

	def test_old_enabled_choice_carries_over_and_reruns_are_harmless(self):
		frappe.db.set_single_value("Passkey Settings", rename_patch.NEW, 0)
		self._delete(rename_patch.OLD)
		frappe.db.sql(
			"insert into `tabSingles` (doctype, field, value) values (%s, %s, %s)",
			("Passkey Settings", rename_patch.OLD, "1"),
		)
		rename_patch.execute()
		rename_patch.execute()
		self.assertEqual(self._rows(rename_patch.OLD), ())
		self.assertEqual([row[0] for row in self._rows(rename_patch.NEW)], ["1"])

	def test_no_old_row_leaves_the_new_field_alone(self):
		frappe.db.set_single_value("Passkey Settings", rename_patch.NEW, 1)
		self._delete(rename_patch.OLD)
		rename_patch.execute()
		self.assertEqual([row[0] for row in self._rows(rename_patch.NEW)], ["1"])


class TestMapOldEnrollmentPolicy(IntegrationTestCase):
	FIELDS = (
		"passkey_enrollment_policy",
		"passkey_enforce_scope",
		"passkey_everyone_else",
		"passkey_enforce_after",
		"passkey_enforce_allow_hybrid",
		"passkey_enforce_privileged_always",
	)

	def setUp(self):
		self._saved = self._stored()
		self._saved_exemptions = {
			user: boot.get_default_value(f"{user}_passkey_exempt")
			for (user,) in frappe.db.sql(
				"select distinct parent from `tabHas Role` where parenttype=%s and role=%s",
				("User", "Passkey Enforcement Exempt"),
			)
		}
		self.addCleanup(self._restore)

	def _stored(self):
		return dict(
			frappe.db.sql(
				"select field, value from `tabSingles` where doctype=%s and field in %s",
				("Passkey Settings", self.FIELDS),
			)
		)

	def _restore(self):
		self._seed(self._saved)
		for user, value in self._saved_exemptions.items():
			if value is None:
				boot.set_exempt(user, False)
			else:
				frappe.db.set_default(f"{user}_passkey_exempt", value, parent=boot.DEFAULTS_PARENT)
		frappe.clear_cache(doctype="Passkey Settings")

	def _seed(self, values):
		frappe.db.sql(
			"delete from `tabSingles` where doctype=%s and field in %s", ("Passkey Settings", self.FIELDS)
		)
		for field, value in values.items():
			frappe.db.sql(
				"insert into `tabSingles` (doctype, field, value) values (%s, %s, %s)",
				("Passkey Settings", field, value),
			)

	def _migrate(self, **old):
		self._seed({"passkey_everyone_else": "Nudge", **old})
		policy_patch.execute()
		policy_patch.execute()
		return self._stored()

	def test_old_default_scope_without_enforce_becomes_no_one(self):
		after = self._migrate(
			passkey_enrollment_policy="Nudge",
			passkey_enforce_scope="All Users",
			passkey_enforce_privileged_always="1",
		)
		self.assertEqual(after["passkey_enforce_scope"], "No one")
		self.assertEqual(after["passkey_everyone_else"], "Nudge")
		self.assertNotIn("passkey_enrollment_policy", after)
		frappe.clear_cache(doctype="Passkey Settings")
		settings = frappe.get_doc("Passkey Settings")
		self.assertFalse(boot._user_in_enforce_scope("Administrator", settings))
		self.assertFalse(boot.is_enforcing(settings))

	def test_old_enforce_keeps_its_scope_and_drops_a_stale_date(self):
		after = self._migrate(
			passkey_enrollment_policy="Enforce",
			passkey_enforce_scope="Selected Roles",
			passkey_enforce_after="2099-01-01",
			passkey_enforce_privileged_always="1",
		)
		self.assertEqual(after["passkey_enforce_scope"], "Selected roles")
		self.assertFalse(after.get("passkey_enforce_after"))
		self.assertEqual(after["passkey_enforce_privileged_always"], "1")

	def test_legacy_role_exemption_survives_migration_and_rerun(self):
		role = "Passkey Enforcement Exempt"
		if not frappe.db.exists("Role", role):
			frappe.get_doc({"doctype": "Role", "role_name": role}).insert(ignore_permissions=True)
			self.addCleanup(
				delete_fixture, "Role", role, force=1, ignore_permissions=True, delete_permanently=True
			)
		user = make_user()
		self.addCleanup(
			delete_fixture, "User", user, force=1, ignore_permissions=True, delete_permanently=True
		)
		self.addCleanup(boot.set_exempt, user, False)
		frappe.get_doc("User", user).add_roles(role)
		self.assertFalse(boot.is_exempt(user))
		self._migrate(passkey_enrollment_policy="Enforce", passkey_enforce_scope="All Users")
		self.assertTrue(boot.is_exempt(user))
		self.assertFalse(boot._user_in_enforce_scope(user, frappe.get_doc("Passkey Settings")))
		self.assertTrue(frappe.db.exists("Has Role", {"parent": user, "parenttype": "User", "role": role}))

	def test_enforce_after_date_keeps_the_date(self):
		after = self._migrate(
			passkey_enrollment_policy="Enforce After Date",
			passkey_enforce_scope="All Users",
			passkey_enforce_after="2099-01-01",
		)
		self.assertEqual(after["passkey_enforce_scope"], "All users")
		self.assertEqual(after["passkey_enforce_after"], "2099-01-01")

	def test_old_off_turns_everyone_else_off(self):
		after = self._migrate(passkey_enrollment_policy="Off", passkey_enforce_scope="All Users")
		self.assertEqual(after["passkey_enforce_scope"], "No one")
		self.assertEqual(after["passkey_everyone_else"], "Off")

	def test_current_values_are_left_alone(self):
		after = self._migrate(passkey_enforce_scope="All users")
		self.assertEqual(after["passkey_enforce_scope"], "All users")

	def test_upgraded_settings_save_again(self):
		self._migrate(passkey_enrollment_policy="Nudge", passkey_enforce_scope="All Users")
		frappe.clear_cache(doctype="Passkey Settings")
		frappe.get_doc("Passkey Settings").save()


class TestStoreDefaultsForZeroLimits(IntegrationTestCase):
	def setUp(self):
		saved = {
			fieldname: frappe.db.get_single_value("Passkey Settings", fieldname, cache=False)
			for fieldname in zero_limits_patch.DEFAULTS
		}
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", saved)

	def _stored(self) -> dict:
		return {
			fieldname: cint(frappe.db.get_single_value("Passkey Settings", fieldname, cache=False))
			for fieldname in zero_limits_patch.DEFAULTS
		}

	def test_a_stored_zero_cap_or_window_becomes_its_default(self):
		frappe.db.set_single_value(
			"Passkey Settings", {"passkey_max_per_user": 0, "passkey_reauth_window": 0}
		)
		zero_limits_patch.execute()
		self.assertEqual(self._stored(), {"passkey_max_per_user": 10, "passkey_reauth_window": 600})

	def test_set_cap_and_window_are_left_alone(self):
		frappe.db.set_single_value(
			"Passkey Settings", {"passkey_max_per_user": 3, "passkey_reauth_window": 1}
		)
		zero_limits_patch.execute()
		self.assertEqual(self._stored(), {"passkey_max_per_user": 3, "passkey_reauth_window": 1})

	def test_a_site_with_no_stored_settings_keeps_the_declared_defaults(self):
		"""With no row at all, every field reads its declared default; one stored row would end that."""
		doctype, scope = SETTINGS_SCOPES["Passkey Settings"]
		self.addCleanup(flush_settings_cache)
		rows = frappe.db.get_values(doctype, scope, "*", as_dict=True, order_by="field")
		self.addCleanup(restore_rows, doctype, scope, rows)
		frappe.db.delete(doctype, scope)
		zero_limits_patch.execute()
		flush_settings_cache()
		self.assertEqual(frappe.get_doc("Passkey Settings").passkey_notify_on_change, 1)


class TestCleanStoredTransports(IntegrationTestCase):
	def test_stored_transports_keep_only_token_shaped_names_and_reruns_are_harmless(self):
		user = make_user(self)
		rows = {
			'["internal", "<img src=x onerror=alert(1)>"]': '["internal"]',
			"<img src=x>": "[]",
			'["usb"]': '["usb"]',
		}
		names = {}
		for stored in rows:
			name = make_credential(user).name
			frappe.db.set_value("WebAuthn Credential", name, "transports", stored, update_modified=False)
			names[stored] = name
		modified = frappe.db.get_value("WebAuthn Credential", names['["usb"]'], "modified")
		with past_the_write_cap() as commit:
			for _run in range(2):
				transports_patch.execute()
				for stored, expected in rows.items():
					self.assertEqual(
						frappe.db.get_value("WebAuthn Credential", names[stored], "transports"), expected
					)
		self.assertTrue(commit.called)
		self.assertFalse(frappe.db.auto_commit_on_many_writes)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", names['["usb"]'], "modified"), modified)


class TestCleanStoredLabels(IntegrationTestCase):
	def test_stored_labels_keep_no_angle_brackets_and_reruns_are_harmless(self):
		user = make_user(self)
		rows = {"Key <img src=x onerror=alert(1)//": "Key img src=x onerror=alert(1)//", "Laptop": "Laptop"}
		names = {}
		for stored in rows:
			name = make_credential(user).name
			frappe.db.set_value("WebAuthn Credential", name, "label", stored, update_modified=False)
			names[stored] = name
		modified = frappe.db.get_value("WebAuthn Credential", names["Laptop"], "modified")
		with past_the_write_cap() as commit:
			for _run in range(2):
				labels_patch.execute()
				for stored, expected in rows.items():
					self.assertEqual(
						frappe.db.get_value("WebAuthn Credential", names[stored], "label"), expected
					)
		self.assertTrue(commit.called)
		self.assertFalse(frappe.db.auto_commit_on_many_writes)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", names["Laptop"], "modified"), modified)


class TestCleanStoredLastUsedIp(IntegrationTestCase):
	def test_a_stored_last_use_address_keeps_only_its_ip_and_reruns_are_harmless(self):
		user = make_user(self)
		rows = {
			"203.0.113.9": "203.0.113.9",
			"2001:db8::7": "2001:db8::7",
			"<img src=x onerror=alert(1)>": None,
			"fe80::1%<img src=x>": None,
			"203.0.113.9, 198.51.100.2": None,
			"203.0.113.8:443": "203.0.113.8",
			"[2001:db8::8]:443": "2001:db8::8",
			"[fe80::1%eth0]:443": None,
		}
		names = {}
		for stored in rows:
			name = make_credential(user).name
			frappe.db.set_value("WebAuthn Credential", name, "last_used_ip", stored, update_modified=False)
			names[stored] = name
		modified = frappe.db.get_value(
			"WebAuthn Credential", names["<img src=x onerror=alert(1)>"], "modified"
		)
		with past_the_write_cap() as commit:
			for _run in range(2):
				last_used_ip_patch.execute()
				for stored, expected in rows.items():
					self.assertEqual(
						frappe.db.get_value("WebAuthn Credential", names[stored], "last_used_ip"), expected
					)
		self.assertTrue(commit.called)
		self.assertFalse(frappe.db.auto_commit_on_many_writes)
		self.assertEqual(
			frappe.db.get_value("WebAuthn Credential", names["<img src=x onerror=alert(1)>"], "modified"),
			modified,
		)

	def test_the_write_cap_is_back_on_when_the_cleanup_fails(self):
		"""The write-cap opt-out is off again, so the rest of a ``--skip-failing`` migrate keeps
		the cap."""
		name = make_credential(make_user(self)).name
		frappe.db.set_value(
			"WebAuthn Credential", name, "last_used_ip", "203.0.113.8:443", update_modified=False
		)
		failure = RuntimeError("cleanup failed")
		with (
			past_the_write_cap(),
			patch.object(last_used_ip_patch, "clean_ip_address", side_effect=failure),
			self.assertRaisesRegex(RuntimeError, "cleanup failed"),
		):
			last_used_ip_patch.execute()
		self.assertFalse(frappe.db.auto_commit_on_many_writes)
