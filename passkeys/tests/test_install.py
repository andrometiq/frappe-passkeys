# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Install / uninstall hooks, the native-core handover switch, and credential export / import."""

import base64
import json
import os
import stat
import types
import unittest
from unittest.mock import patch

import frappe
from frappe.utils import cint

from passkeys import install
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	arrange_mode_floor,
	arrange_settings,
	flush_settings_cache,
)
from passkeys.tests.factories import delete_test_user, make_credential, make_handle, make_user


class TestFrappeVersionFloor(unittest.TestCase):
	def test_below_floor_refused(self):
		for version in ("15.107.9", "16.18.2", "15.0.0-dev"):
			with self.subTest(version=version), self.assertRaises(frappe.ValidationError):
				install.check_frappe_version(version)

	def test_at_or_above_floor_and_other_lines_accepted(self):
		for version in ("15.108.0", "15.121.1", "16.18.3", "16.35.0+abc", "17.0.0-dev"):
			with self.subTest(version=version):
				install.check_frappe_version(version)

	def test_running_frappe_satisfies_floor(self):
		install.check_frappe_version()


class TestInstallGuards(PinnedSiteRp, IntegrationTestCase):
	def test_fresh_install_onto_native_core_is_refused(self):
		with patch("passkeys.install.is_core_native", return_value=True):
			self.assertRaises(frappe.ValidationError, install.before_install)

	def test_fresh_install_refuses_partial_native_module_without_handover_marker(self):
		with (
			patch("passkeys.install.core_module_present", return_value=True),
			patch("passkeys.install.is_core_native", return_value=False),
		):
			self.assertRaises(frappe.ValidationError, install.before_install)

	def test_before_install_passes_on_this_bench(self):
		install.before_install()  # must not raise


class TestAfterInstall(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self._stored_settings = frappe.db.sql(
			"select `field`, `value` from `tabSingles` where `doctype` = 'Passkey Settings'"
		)

	def tearDown(self):
		frappe.db.delete("Singles", {"doctype": "Passkey Settings"})
		for field, value in self._stored_settings:
			frappe.db.sql(
				"insert into `tabSingles` (`doctype`, `field`, `value`) values (%s, %s, %s)",
				("Passkey Settings", field, value),
			)
		flush_settings_cache()
		install.sync_user_form_section()
		super().tearDown()

	def test_persists_declared_settings_defaults_and_adds_the_user_form_section(self):
		frappe.db.delete("Singles", {"doctype": "Passkey Settings"})
		install._remove_user_form_section()
		flush_settings_cache()

		install.after_install()

		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_notify_on_change"), 1)
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_enforce_scope"), "No one")
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_everyone_else"), "Nudge")
		self.assertEqual(
			frappe.db.get_single_value("Passkey Settings", "passkey_enforce_privileged_always"), 1
		)
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "login_with_passkey"), 0)
		self.assertTrue(
			frappe.db.exists("Custom Field", {"dt": "User", "fieldname": install.USER_FORM_HTML_FIELD})
		)

	def test_puts_my_passkeys_in_the_user_menu_where_core_syncs_app_navbar_items(self):
		"""v16 syncs app navbar items on migrate only, so a fresh install syncs them too; v15 never
		does, and its My Settings opens the User form. The item never opens the manager dialog."""
		hook = next(i for i in frappe.get_hooks("standard_navbar_items") if i["item_label"] == "My Passkeys")
		self.assertNotIn("openManagerDialog", hook["action"])
		mine = {"parent": "Navbar Settings", "item_label": "My Passkeys"}
		frappe.db.delete("Navbar Item", mine)
		frappe.clear_document_cache("Navbar Settings", "Navbar Settings")

		for _install in range(2):  # a reinstall runs the hooks again
			for method in frappe.get_hooks("after_install", app_name="passkeys"):
				frappe.get_attr(method)()

		try:
			from frappe.core.doctype.navbar_settings.navbar_settings import sync_standard_items
		except ImportError:
			self.assertFalse(frappe.db.exists("Navbar Item", mine))
			return
		self.assertEqual(frappe.db.get_value("Navbar Item", mine, "action"), hook["action"])
		self.assertEqual(frappe.db.count("Navbar Item", mine), 1, "a reinstall adds no second item")


class TestCoreHandoverCapability(unittest.TestCase):
	def tearDown(self):
		install._CORE_NATIVE = None

	def test_module_presence_without_contract_does_not_make_app_dormant(self):
		install._CORE_NATIVE = None
		with (
			patch("passkeys.install.core_module_present", return_value=True),
			patch("passkeys.install.importlib.import_module", return_value=types.SimpleNamespace()),
		):
			self.assertFalse(install.is_core_native())

	def test_exact_handover_contract_makes_app_dormant(self):
		install._CORE_NATIVE = None
		module = types.SimpleNamespace(FRAPPE_PASSKEYS_APP_HANDOVER=install.CORE_HANDOVER_CAPABILITY)
		with (
			patch("passkeys.install.core_module_present", return_value=True),
			patch("passkeys.install.importlib.import_module", return_value=module),
		):
			self.assertTrue(install.is_core_native())


class TestUninstallGuards(PinnedSiteRp, IntegrationTestCase):
	def _make_user(self) -> str:
		return make_user(self)

	def test_blocks_while_any_user_is_passkey_only(self):
		user = self._make_user()
		make_credential(user)
		arrange_mode_floor(self)  # mode floor for the flagged handle
		make_handle(user, passkey_only_login=1)

		with self.assertRaises(frappe.ValidationError) as ctx:
			install.before_uninstall()
		self.assertIn(user, str(ctx.exception))

		frappe.db.set_value("WebAuthn User Handle", {"user": user}, "passkey_only_login", 0)
		install.before_uninstall()  # must not raise

	def test_blocks_when_no_login_method_would_survive(self):
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)
		arrange_settings(self, doctype="System Settings", login_with_email_link=0)
		if frappe.db.exists("Social Login Key", {"enable_social_login": 1}) or cint(
			frappe.db.get_single_value("LDAP Settings", "enabled")
		):
			self.skipTest("another login method is configured on this site")

		self.assertRaises(frappe.ValidationError, install.before_uninstall)

		arrange_settings(self, doctype="System Settings", login_with_email_link=1)
		install.before_uninstall()  # must not raise

	def test_uninstall_deletes_passkeys_default_rows(self):
		frappe.db.set_default("someone_passkey_nudge", '{"declines": 1}', parent=install.DEFAULTS_PARENT)
		self.assertTrue(frappe.db.exists("DefaultValue", {"parent": install.DEFAULTS_PARENT}))

		install.before_uninstall()

		self.assertFalse(frappe.db.exists("DefaultValue", {"parent": install.DEFAULTS_PARENT}))


class TestCredentialExportImport(PinnedSiteRp, IntegrationTestCase):
	"""L1: an uninstall exports the credential tables (which it is about to drop) so
	removal is non-destructive, and a documented console helper restores them
	idempotently on reinstall while refusing identifier-matched data conflicts."""

	def setUp(self):
		super().setUp()
		arrange_mode_floor(self)  # floor for flagged handles + the flagged-handle import insert

	def _make_user(self) -> str:
		user = make_user(self)
		# Restored rows (import_credentials inserts) are not tracked by the User
		# force-delete cascade, so purge the WebAuthn rows explicitly — a leaked
		# passkey_only_login=1 handle would poison the uninstall-lockout guards.
		self.addCleanup(self._purge_user, user)
		return user

	def _purge_user(self, user: str) -> None:
		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})

	def _export_path(self) -> str:
		path = frappe.get_site_path(
			"private", "files", f"passkeys-export-test-{frappe.generate_hash(length=8)}.json"
		)
		self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
		return path

	def test_the_uninstall_export_name_cannot_be_guessed_from_the_time(self):
		"""No File row holds the export, so its name is the only thing between it and a guess."""
		make_credential(self._make_user())
		paths = [install.export_credentials() for _ in range(2)]
		for path in paths:
			self.addCleanup(os.remove, path)
		names = [os.path.basename(path) for path in paths]
		for name in names:
			self.assertRegex(name, r"^passkeys-credentials-\d{8}-\d{6}-[0-9a-f]{16}\.json$")
		self.assertNotEqual(names[0], names[1])
		self.assertEqual(os.path.dirname(paths[0]), frappe.get_site_path("private", "files"))

	def test_export_import_round_trip(self):
		user = self._make_user()
		cred = make_credential(user, sign_count=7, label="Yubikey 5")
		make_handle(user)
		other_user = self._make_user()
		other_cred = make_credential(other_user)
		make_handle(other_user)

		path = install.export_credentials(self._export_path())
		self.assertTrue(os.path.exists(path))
		with open(path) as fh:
			data = json.load(fh)
		self.assertEqual(data["schema"], install.CREDENTIAL_EXPORT_SCHEMA)
		self.assertIn(cred.credential_id_sha256, [c["credential_id_sha256"] for c in data["credentials"]])

		# Remove only this test user's rows. A shared integration site must never
		# lose unrelated credentials merely to simulate an empty reinstall.
		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertGreaterEqual(summary["credentials_created"], 1)
		self.assertGreaterEqual(summary["handles_created"], 1)
		restored = frappe.db.get_value(
			"WebAuthn Credential",
			{"credential_id_sha256": cred.credential_id_sha256},
			["sign_count", "label"],
			as_dict=True,
		)
		self.assertEqual(cint(restored.sign_count), 7)  # the counter is restored, never reset
		self.assertEqual(restored.label, "Yubikey 5")
		self.assertTrue(frappe.db.exists("WebAuthn Credential", other_cred.name))

	def test_import_is_idempotent(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)

		path = install.export_credentials(self._export_path())
		# the rows are still present → a re-import creates nothing and skips them
		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertEqual(summary["handles_created"], 0)
		self.assertGreaterEqual(summary["credentials_skipped"], 1)
		self.assertGreaterEqual(summary["handles_skipped"], 1)

	def test_import_cleans_a_row_as_an_insert(self):
		"""A signed export is still client data at its source, and one written before the upgrade
		holds values as they were then sent: the import cleans them as an insert, and a re-run
		compares the export as the insert cleaned it, so it skips the rows it created."""
		client_data = base64.urlsafe_b64encode(b'{"type":"webauthn.create"}').rstrip(b"=").decode()
		cleaned = {
			"transports": ('["nfc", "<svg onload=alert(1)>"]', '["nfc"]'),
			"label": ("Key <svg onload=alert(1)//", "Key svg onload=alert(1)//"),
			"rp_id": (" EXAMPLE.com", "example.com"),
			"client_data_json": (f"{client_data[:5]}<!>{client_data[5:]}==", client_data),
		}
		addresses = {"203.0.113.8:443": "203.0.113.8", "<img src=x>": None}
		user = self._make_user()
		credentials = {make_credential(user).credential_id_sha256: address for address in addresses}
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		for row in data["credentials"]:
			if row["credential_id_sha256"] in credentials:
				row.update({field: values[0] for field, values in cleaned.items()})
				row["last_used_ip"] = credentials[row["credential_id_sha256"]]
		self._dump(data, path)
		frappe.db.delete("WebAuthn Credential", {"user": user})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 2)
		for sha256, address in credentials.items():
			restored = frappe.db.get_value(
				"WebAuthn Credential",
				{"credential_id_sha256": sha256},
				[*cleaned, "last_used_ip"],
				as_dict=True,
			)
			self.assertEqual(
				restored,
				{
					**{field: values[1] for field, values in cleaned.items()},
					"last_used_ip": addresses[address],
				},
			)
		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertGreaterEqual(summary["credentials_skipped"], 2)
		self.assertEqual([line for line in summary["rejected"] if repr(user) in line], [])

	def test_import_blanks_client_data_it_cannot_decode(self):
		"""Client data stored before the upgrade that doesn't decode (a partial quantum, a
		non-ASCII character) is stored blank, so one old row can't stop the import of the rest."""
		client_data = base64.urlsafe_b64encode(b'{"type":"webauthn.create"}').rstrip(b"=").decode()
		values = {"abcde": "", "\u00e9": "", client_data: client_data}
		user = self._make_user()
		credentials = {make_credential(user).credential_id_sha256: value for value in values}
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		for row in data["credentials"]:
			if row["credential_id_sha256"] in credentials:
				row["client_data_json"] = credentials[row["credential_id_sha256"]]
		self._dump(data, path)
		frappe.db.delete("WebAuthn Credential", {"user": user})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 3)
		self.assertEqual([line for line in summary["rejected"] if repr(user) in line], [])
		for sha256, value in credentials.items():
			stored = frappe.db.get_value(
				"WebAuthn Credential", {"credential_id_sha256": sha256}, "client_data_json"
			)
			self.assertEqual(stored or "", values[value])

	def test_allow_existing_compares_a_live_row_as_an_insert_stores_it(self):
		"""A live row stored before the client-data re-encode (junk characters, padding) matches its
		own export, both sides cleaned as an insert cleans them, so a re-import skips it. A different
		key or counter still conflicts."""
		client_data = base64.urlsafe_b64encode(b'{"type":"webauthn.get"}').rstrip(b"=").decode()
		stored = f"{client_data[:5]}<!>{client_data[5:]}=="
		user = self._make_user()
		same, other_key, other_counter = (make_credential(user) for _n in range(3))
		make_handle(user)
		for cred in (same, other_key, other_counter):
			frappe.db.set_value(
				"WebAuthn Credential", cred.name, "client_data_json", stored, update_modified=False
			)
		path = install.export_credentials(self._export_path())
		frappe.db.set_value(
			"WebAuthn Credential",
			other_key.name,
			"public_key",
			other_key.public_key[::-1],
			update_modified=False,
		)
		frappe.db.set_value("WebAuthn Credential", other_counter.name, "sign_count", 9, update_modified=False)

		summary = install.import_credentials(path, allow_existing=True)

		self.assertEqual(summary["credentials_created"], 0)
		conflict = f"credentials: user={user!r}: existing credential conflicts with export"
		self.assertEqual([line for line in summary["rejected"] if repr(user) in line], [conflict] * 2)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", same.name, "client_data_json"), stored)

	def test_allow_existing_rejects_weaker_existing_credential(self):
		user = self._make_user()
		cred = make_credential(user, sign_count=100)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		frappe.db.set_value("WebAuthn Credential", cred.name, "sign_count", 1, update_modified=False)

		summary = install.import_credentials(path, allow_existing=True)

		self.assertIn(
			f"credentials: user={user!r}: existing credential conflicts with export",
			summary["rejected"],
		)
		self.assertEqual(cint(frappe.db.get_value("WebAuthn Credential", cred.name, "sign_count")), 1)

	def test_allow_existing_rejects_cleared_passkey_only_flag(self):
		user = self._make_user()
		make_credential(user)
		handle = make_handle(user, passkey_only_login=1)
		path = install.export_credentials(self._export_path())
		frappe.db.set_value("WebAuthn User Handle", handle.name, "passkey_only_login", 0)

		summary = install.import_credentials(path, allow_existing=True)

		self.assertIn(
			f"handles: user={user!r}: existing user handle conflicts with export",
			summary["rejected"],
		)
		self.assertEqual(
			cint(frappe.db.get_value("WebAuthn User Handle", handle.name, "passkey_only_login")), 0
		)

	def test_restores_passkey_only_handle(self):
		# credentials are restored before handles, so a passkey_only_login handle
		# clears its enabled-credential floor on insert.
		user = self._make_user()
		make_credential(user, enabled=1)
		make_handle(user, passkey_only_login=1)

		path = install.export_credentials(self._export_path())
		frappe.db.delete("WebAuthn User Handle", {"user": user})
		frappe.db.delete("WebAuthn Credential", {"user": user})

		install.import_credentials(path, allow_existing=True)
		self.assertEqual(
			cint(frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login")), 1
		)

	def test_a_failed_import_restores_none_of_its_rows(self):
		"""A handle row that fails after its credential went in leaves nothing behind, so the
		operator repairs the cause and runs the import again with no manual rollback."""
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})
		restore_row = install._restore_row

		def fail_on_handle(doctype, row):
			if doctype == "WebAuthn User Handle":
				frappe.throw("handle refused", frappe.ValidationError)
			restore_row(doctype, row)

		with (
			patch("passkeys.install._restore_row", side_effect=fail_on_handle),
			self.assertRaises(frappe.ValidationError),
		):
			install.import_credentials(path, allow_existing=True)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual((summary["credentials_created"], summary["handles_created"]), (1, 1))

	def test_default_path_lands_in_private_files(self):
		user = self._make_user()
		make_credential(user)

		path = install.export_credentials()
		self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
		self.assertIn(os.path.join("private", "files"), path)
		self.assertTrue(path.endswith(".json"))
		self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

	def test_import_rejects_a_foreign_file(self):
		path = self._export_path()
		with open(path, "w") as fh:
			fh.write('{"schema": "not-a-passkeys-export"}')
		self.assertRaises(frappe.ValidationError, install.import_credentials, path)

	def test_import_refuses_an_unsigned_version_1_export(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		data["version"] = 1
		data.pop("signature")
		with open(path, "w") as fh:
			fh.write(frappe.as_json(data))

		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})
		with self.assertRaises(frappe.ValidationError):
			install.import_credentials(path, allow_existing=True)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def _dump(self, data: dict, path: str) -> None:
		data["counts"] = {
			"credentials": len(data.get("credentials", [])),
			"user_handles": len(data.get("user_handles", [])),
		}
		data["signature"] = {
			"alg": install.CREDENTIAL_EXPORT_SIGNATURE_ALG,
			"value": install._export_signature(data),
		}
		with open(path, "w") as fh:
			fh.write(frappe.as_json(data))

	def test_import_rejects_unsigned_tampering(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		data["credentials"][0]["user"] = "Administrator"
		with open(path, "w") as fh:
			fh.write(frappe.as_json(data))
		with self.assertRaises(frappe.ValidationError):
			install.import_credentials(path, allow_existing=True)

	def test_import_rejects_a_signed_export_from_another_site(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		data["site"] = "other.localhost"
		self._dump(data, path)
		with self.assertRaises(frappe.ValidationError):
			install.import_credentials(path, allow_existing=True)

	def test_import_refuses_live_data_merge_by_default(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		with self.assertRaises(frappe.ValidationError):
			install.import_credentials(path)

	def test_import_rejects_rows_for_a_nonexistent_user(self):
		# A crafted export cannot bind a public key to an account that does not exist.
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())

		with open(path) as fh:
			data = json.load(fh)
		ghost = f"ghost-{frappe.generate_hash(length=8)}@example.com"
		self.assertFalse(frappe.db.exists("User", ghost))
		for row in data["credentials"] + data["user_handles"]:
			row["user"] = ghost
		self._dump(data, path)
		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertEqual(summary["handles_created"], 0)
		self.assertGreaterEqual(summary["credentials_rejected"], 1)
		self.assertGreaterEqual(summary["handles_rejected"], 1)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": ghost}))
		self.assertFalse(frappe.db.exists("WebAuthn User Handle", {"user": ghost}))

	def test_import_rejects_a_disabled_user(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())

		frappe.db.set_value("User", user, "enabled", 0)
		frappe.db.delete("WebAuthn Credential", {"user": user})
		frappe.db.delete("WebAuthn User Handle", {"user": user})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertGreaterEqual(summary["credentials_rejected"], 1)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def _drop_rows(self, *users: str) -> None:
		for user in users:
			frappe.db.delete("WebAuthn Credential", {"user": user})
			frappe.db.delete("WebAuthn User Handle", {"user": user})

	def _assert_rejected_as_another_account(self, summary: dict, user: str) -> None:
		self.assertGreaterEqual(summary["credentials_rejected"], 1)
		self.assertGreaterEqual(summary["handles_rejected"], 1)
		reasons = [line for line in summary["rejected"] if f"user={user!r}" in line]
		self.assertTrue(reasons)
		for line in reasons:
			self.assertTrue(line.endswith("not the account the export was taken from"), line)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))
		self.assertFalse(frappe.db.exists("WebAuthn User Handle", {"user": user}))

	def test_import_rejects_rows_of_a_user_created_again_after_the_export(self):
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		self._drop_rows(user)
		delete_test_user(user)
		make_user(self, email=user)  # same name, another account

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertEqual(summary["handles_created"], 0)
		self._assert_rejected_as_another_account(summary, user)

	def test_import_rejects_rows_of_an_older_account_renamed_to_the_exported_name(self):
		user = self._make_user()
		older = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		self._drop_rows(user)
		delete_test_user(user)
		frappe.rename_doc("User", older, user)

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertEqual(summary["handles_created"], 0)
		self._assert_rejected_as_another_account(summary, user)

	def test_import_gives_a_user_restored_from_deleted_document_its_rows_back(self):
		"""Restoring the User writes its original creation time back: the same account. It comes
		back disabled (deleting a User disables it first), so it is enabled before the import."""
		user = self._make_user()
		make_credential(user)
		make_handle(user)
		path = install.export_credentials(self._export_path())
		self._drop_rows(user)
		frappe.delete_doc("User", user, force=1, ignore_permissions=True)
		self.addCleanup(frappe.db.delete, "Deleted Document", {"deleted_name": user})
		deleted = frappe.db.get_value("Deleted Document", {"deleted_doctype": "User", "deleted_name": user})
		restore = frappe.get_attr("frappe.core.doctype.deleted_document.deleted_document.restore")
		restore(deleted, alert=False)
		self.assertEqual(frappe.db.get_value("User", user, "enabled"), 0)
		frappe.db.set_value("User", user, "enabled", 1)

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual((summary["credentials_created"], summary["handles_created"]), (1, 1))
		self.assertFalse([line for line in summary["rejected"] if f"user={user!r}" in line])
		self.assertTrue(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def test_an_import_of_a_file_without_account_times_checks_the_export_time(self):
		"""A file written before the export recorded account times is checked against its own
		export time: an account created after it is told apart, and the rest restore."""
		kept = self._make_user()
		user = self._make_user()
		for owner in (kept, user):
			make_credential(owner)
			make_handle(owner)
		path = install.export_credentials(self._export_path())
		with open(path) as fh:
			data = json.load(fh)
		data.pop("user_creation", None)
		self._dump(data, path)
		self._drop_rows(kept, user)
		delete_test_user(user)
		make_user(self, email=user)

		summary = install.import_credentials(path, allow_existing=True)
		self.assertTrue(frappe.db.exists("WebAuthn Credential", {"user": kept}))
		self.assertTrue(frappe.db.exists("WebAuthn User Handle", {"user": kept}))
		self._assert_rejected_as_another_account(summary, user)

	def test_import_rejects_user_handle_substitution(self):
		# The victim already enrolled a passkey (live handle H1). A crafted export claims a
		# DIFFERENT handle for the victim plus a credential (the attacker's key) — the
		# mismatch must reject both so the key is never bound.
		victim = self._make_user()
		make_credential(victim)
		live_handle = make_handle(victim).handle
		path = install.export_credentials(self._export_path())

		with open(path) as fh:
			data = json.load(fh)
		for row in data["user_handles"]:
			row["handle"] = frappe.generate_hash(length=64)  # forged, != H1
		self._dump(data, path)
		# drop the exported credential so a rejection means nothing new is bound to victim
		frappe.db.delete("WebAuthn Credential", {"user": victim})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertEqual(summary["credentials_created"], 0)
		self.assertGreaterEqual(summary["credentials_rejected"], 1)
		self.assertGreaterEqual(summary["handles_rejected"], 1)
		# the victim's live handle is untouched, and no crafted key was bound
		self.assertEqual(frappe.db.get_value("WebAuthn User Handle", {"user": victim}, "handle"), live_handle)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": victim}))

	def test_import_keeps_valid_rows_and_rejects_only_the_bad_ones(self):
		# "import the rest": a mixed file restores the legitimate user's rows while the
		# crafted rows for a nonexistent user are rejected.
		good = self._make_user()
		make_credential(good)
		make_handle(good)
		path = install.export_credentials(self._export_path())

		with open(path) as fh:
			data = json.load(fh)
		ghost = f"ghost-{frappe.generate_hash(length=8)}@example.com"
		data["credentials"].append(
			{
				**data["credentials"][0],
				"user": ghost,
				"credential_id": frappe.generate_hash(length=43),
				"credential_id_sha256": frappe.generate_hash(length=64),
			}
		)
		data["user_handles"].append(
			{**data["user_handles"][0], "user": ghost, "handle": frappe.generate_hash(length=64)}
		)
		self._dump(data, path)
		frappe.db.delete("WebAuthn Credential", {"user": good})
		frappe.db.delete("WebAuthn User Handle", {"user": good})

		summary = install.import_credentials(path, allow_existing=True)
		self.assertGreaterEqual(summary["credentials_created"], 1)
		self.assertGreaterEqual(summary["handles_created"], 1)
		self.assertGreaterEqual(summary["credentials_rejected"], 1)
		self.assertGreaterEqual(summary["handles_rejected"], 1)
		self.assertTrue(frappe.db.exists("WebAuthn Credential", {"user": good}))
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": ghost}))


class TestUserFormSection(PinnedSiteRp, IntegrationTestCase):
	"""The User-form "Passkeys" section is placed DETERMINISTICALLY via programmatic
	Custom Fields (Section Break + HTML wrapper) right after the password / security
	area — not a dashboard section appended at the end. Install adds, after_migrate
	syncs (dropped when core-native), and before_uninstall removes."""

	def tearDown(self):
		install._remove_user_form_section()
		super().tearDown()

	def _field(self, fieldname):
		return frappe.db.get_value(
			"Custom Field",
			{"dt": "User", "fieldname": fieldname},
			["fieldtype", "label", "insert_after", "collapsible"],
			as_dict=True,
		)

	def test_sync_creates_section_and_html_after_the_password_area(self):
		install.sync_user_form_section()

		section = self._field(install.USER_FORM_SECTION_FIELD)
		html = self._field(install.USER_FORM_HTML_FIELD)
		self.assertEqual(section.fieldtype, "Section Break")
		self.assertEqual(section.label, "Passkeys")
		# collapsible ⇒ the section renders collapsed by default (management one click away)
		self.assertEqual(section.collapsible, 1)
		self.assertEqual(html.fieldtype, "HTML")
		# the HTML wrapper sits inside the Passkeys section
		self.assertEqual(html.insert_after, install.USER_FORM_SECTION_FIELD)
		# the section anchors on a real field of the User password area
		self.assertEqual(section.insert_after, install.USER_FORM_ANCHOR)
		self.assertTrue(frappe.get_meta("User").has_field(section.insert_after))

	def test_sync_is_idempotent(self):
		install.sync_user_form_section()
		install.sync_user_form_section()  # must not raise / duplicate
		self.assertTrue(self._field(install.USER_FORM_SECTION_FIELD))
		self.assertTrue(self._field(install.USER_FORM_HTML_FIELD))
		self.assertEqual(
			frappe.db.count("Custom Field", {"dt": "User", "fieldname": install.USER_FORM_HTML_FIELD}), 1
		)

	def test_sync_removes_the_section_when_core_native(self):
		install.sync_user_form_section()
		self.assertTrue(self._field(install.USER_FORM_SECTION_FIELD))

		with patch("passkeys.install.is_core_native", return_value=True):
			install.sync_user_form_section()
		self.assertFalse(self._field(install.USER_FORM_SECTION_FIELD))
		self.assertFalse(self._field(install.USER_FORM_HTML_FIELD))

	def test_removal_is_explicit_and_idempotent(self):
		install.sync_user_form_section()
		self.assertTrue(self._field(install.USER_FORM_HTML_FIELD))

		install._remove_user_form_section()  # the before_uninstall step
		self.assertFalse(self._field(install.USER_FORM_SECTION_FIELD))
		self.assertFalse(self._field(install.USER_FORM_HTML_FIELD))
		install._remove_user_form_section()  # idempotent, must not raise
