# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""The four DocTypes: schemas, credential and user-handle guards, writes refused while
impersonating, and the Passkey Settings change history."""

import json
import re
from pathlib import Path
from unittest.mock import patch

import frappe
from frappe.model import display_fieldtypes
from frappe.utils import cint

from passkeys import boot, ceremony
from passkeys.errors import ImpersonatedSessionRefused
from passkeys.install import DEFAULTS_PARENT
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	arrange_clean_login_policy,
	arrange_mode_floor,
	keep_settings,
)
from passkeys.tests.factories import make_credential, make_handle, make_user


class PasskeyTestCase(PinnedSiteRp, IntegrationTestCase):
	def impersonate(self) -> None:
		"""Flag this Administrator session the way core's ``impersonate`` does; the DocType
		guards read only that flag, whoever impersonates whom."""
		frappe.set_user("Administrator")
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)


class TestDocTypeSchemas(PasskeyTestCase):
	def test_doctypes_installed(self):
		self.assertTrue(frappe.db.table_exists("WebAuthn Credential"))
		self.assertTrue(frappe.db.table_exists("WebAuthn User Handle"))
		self.assertTrue(frappe.get_meta("Passkey Settings").issingle)

	def test_credential_schema(self):
		meta = frappe.get_meta("WebAuthn Credential")
		self.assertEqual(meta.autoname, "hash")
		self.assertTrue(meta.track_changes)
		self.assertTrue(meta.get_field("credential_id_sha256").unique)
		self.assertEqual(meta.get_field("sign_count").fieldtype, "Long Int")
		self.assertEqual(meta.get_field("credential_id").fieldtype, "Long Text")
		self.assertEqual(meta.get_field("discoverable").default, "Unknown")
		# permissions philosophy: no role gets create
		self.assertFalse(any(perm.get("create") for perm in meta.permissions))
		roles = {perm.role for perm in meta.permissions}
		self.assertEqual(roles, {"System Manager"})

	def test_user_handle_schema(self):
		meta = frappe.get_meta("WebAuthn User Handle")
		self.assertEqual(meta.autoname, "hash")
		self.assertTrue(meta.get_field("user").unique)
		self.assertTrue(meta.get_field("handle").unique)
		self.assertFalse(any(perm.get("create") or perm.get("delete") for perm in meta.permissions))

	def test_settings_defaults(self):
		meta = frappe.get_meta("Passkey Settings")
		for fieldname, default in (
			("login_with_passkey", "0"),
			("passkey_as_second_factor", "0"),
			("passkey_2fa_allow_otp_fallback", "1"),
			("passkey_sign_count_hard_fail", "0"),
			("passkey_max_per_user", "10"),
			("passkey_reauth_window", "600"),
			("passkey_allow_first_enrollment_on_external_login", "1"),
			("passkey_enforce_scope", "No one"),
			("passkey_enforce_privileged_always", "1"),
			("passkey_everyone_else", "Nudge"),
			("passkey_nudge_max_prompts", "3"),
			("passkey_nudge_cooldown_days", "30"),
			("passkey_conditional_create", "1"),
			("passkey_enforce_grace_logins", "3"),
			("passkey_enforce_incapable", "Degrade to Nudge"),
			("passkey_notify_on_change", "1"),
			("passkey_notify_password_fallback", "0"),
		):
			self.assertEqual(meta.get_field(fieldname).default, default, fieldname)
		# install persisted the defaults with all modes OFF
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_max_per_user"), 10)
		self.assertEqual(frappe.db.get_single_value("Passkey Settings", "passkey_reauth_window"), 600)

	def test_system_managers_rule_comes_before_the_scope_it_adds_to(self):
		# So a default site doesn't read "No one" while System Managers are required.
		meta = frappe.get_meta("Passkey Settings")
		order = [field.fieldname for field in meta.fields]
		self.assertEqual(
			order[order.index("enrollment_section") + 1 : order.index("passkey_enforce_scope") + 1],
			["passkey_enforce_privileged_always", "passkey_enforce_scope"],
		)
		self.assertEqual(meta.get_field("passkey_enforce_scope").label, "Also require a passkey from")

	def test_each_settings_tab_opens_with_a_link_to_its_guide_section(self):
		guide = Path(frappe.get_app_path("passkeys")).parent / "docs" / "configuration.md"
		anchors = {
			re.sub(r"[^\w\- ]", "", line[3:].strip().lower()).replace(" ", "-")
			for line in guide.read_text(encoding="utf-8").splitlines()
			if line.startswith("## ")
		}
		link = re.compile(
			r'<a href="https://andrometiq\.github\.io/frappe-passkeys/configuration\.html#([\w-]+)"'
			r' target="_blank" rel="noopener noreferrer">Learn more</a>'
		)
		fields = frappe.get_meta("Passkey Settings").fields
		tabs = [index for index, field in enumerate(fields) if field.fieldtype == "Tab Break"]
		for index in tabs:
			section = fields[index + 1]
			with self.subTest(tab=fields[index].fieldname):
				self.assertEqual((section.fieldtype, section.label), ("Section Break", None))
				match = link.fullmatch(section.description or "")
				self.assertIsNotNone(match, section.description)
				self.assertIn(match[1], anchors)

	def test_settings_descriptions_link_the_docs_site_not_repo_paths(self):
		descriptions = [field.description or "" for field in frappe.get_meta("Passkey Settings").fields]
		self.assertEqual([text for text in descriptions if re.search(r"docs/[\w-]+\.md", text)], [])
		self.assertIn(
			'see the <a href="https://andrometiq.github.io/frappe-passkeys/mobile-apps.html" target="_blank"'
			' rel="noopener noreferrer">mobile apps guide</a>.',
			frappe.get_meta("Passkey Settings").get_field("passkey_app_origins").description,
		)

	def test_messages_quote_only_labels_the_forms_show(self):
		"""A setting named in quotes in a message is one the admin can find: a field label on
		these forms, or a Passkey Settings option. And no ``_("…")`` or ``__("…")`` call in the
		app's Python or public JS translates a field label alone, without quotes."""
		labels = set()
		for doctype in ("Passkey Settings", "System Settings", "WebAuthn User Handle"):
			fields = frappe.get_meta(doctype).fields
			labels.update(field.label for field in fields if field.fieldtype not in display_fieldtypes)
		names = labels | {"All"}  # the role
		for field in frappe.get_meta("Passkey Settings").fields:
			if field.fieldtype == "Select":
				names.update(field.options.split("\n"))
		app = Path(frappe.get_app_path("passkeys"))
		sources = [path for path in app.rglob("*.py") if "tests" not in path.relative_to(app).parts]
		sources += (app / "public" / "js").glob("*.js")
		quoted = re.compile(r"(?<![\w'])'([A-Z][^'\n]*?)'(?!\w)")
		unknown = [
			f"{path.relative_to(app)}: '{name}'"
			for path in sources
			for name in quoted.findall(path.read_text(encoding="utf-8"))
			if name not in names
		]
		self.assertEqual(unknown, [])
		# A bare translatable label names a field without the quotes this check reads; take the
		# label from the meta and quote it in the message instead.
		translatable = re.compile(r"(?<!\w)_{1,2}\(\s*\"([^\"\n]+)\"\s*\)")
		bare = [
			f"{path.relative_to(app)}: {name}"
			for path in sources
			for name in translatable.findall(path.read_text(encoding="utf-8"))
			if name in labels
		]
		self.assertEqual(bare, [])


class TestWebAuthnCredential(PasskeyTestCase):
	def test_credential_id_sha256_globally_unique(self):
		user = make_user(self)
		credential = make_credential(user)
		other_user = make_user(self)
		with self.assertRaises((frappe.UniqueValidationError, frappe.DuplicateEntryError)):
			make_credential(other_user, credential_id_sha256=credential.credential_id_sha256)

	def test_label_is_sanitized_and_capped(self):
		user = make_user(self)
		credential = make_credential(user, label="<script>alert(1)</script>My Key")
		self.assertNotIn("<", credential.label)
		self.assertIn("My Key", credential.label)
		credential = make_credential(user, label="My Key <img src=x onerror=alert(1)//")
		self.assertEqual(credential.label, "My Key img src=x onerror=alert(1)//")

		credential.label = "x" * 400
		credential.save()
		self.assertEqual(len(credential.label), 140)

	def test_insert_keeps_only_token_shaped_transports(self):
		user = make_user(self)
		for given, expected in (
			('["usb", "<b>x</b>", "smart-card", "usb"]', '["usb", "smart-card"]'),
			(json.dumps([f"t-{'x' * n}" for n in range(12)]), json.dumps([f"t-{'x' * n}" for n in range(8)])),
			('{"usb": 1}', "[]"),
			("<img src=x>", "[]"),
		):
			with self.subTest(given=given):
				self.assertEqual(make_credential(user, transports=given).transports, expected)

	def test_backup_eligible_is_write_once(self):
		credential = make_credential(make_user(self))
		credential.backup_eligible = 1
		self.assertRaises(frappe.ValidationError, credential.save)

	def test_credential_identity_is_immutable_but_runtime_updates_still_work(self):
		credential = make_credential(make_user(self), label="Original", sign_count=3)
		for field, value in (
			("user", make_user(self)),
			("credential_id", "tampered-credential-id"),
			("credential_id_sha256", "0" * 64),
			("public_key", "tampered-public-key"),
		):
			with self.subTest(field=field):
				credential.reload()
				setattr(credential, field, value)
				with self.assertRaises(frappe.ValidationError):
					credential.save()

		credential.reload()
		credential.label = "Renamed"
		credential.save()
		self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, "label"), "Renamed")

		frappe.db.set_value(credential.doctype, credential.name, "sign_count", 9, update_modified=False)
		self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, "sign_count"), 9)

	def test_a_save_changes_only_the_label_and_enabled(self):
		"""Core doesn't enforce read_only on the server, so a System Manager's set_value could reach
		any field. The app's own writes (counter, flags, last use) go through frappe.db.set_value,
		and a save keeps their stored values instead."""
		from frappe.client import set_value

		user = make_user(self)
		make_credential(user)  # another enabled passkey, so a disable isn't the last one
		credential = make_credential(user, sign_count=10, transports='["usb"]')
		for field, value in (
			("transports", '["usb", "<b>x</b>"]'),
			("discoverable", "No"),
			("rp_id", "other.example.org"),
		):
			with self.subTest(field=field, value=value):
				stored = frappe.db.get_value(credential.doctype, credential.name, field)
				with self.assertRaisesRegex(frappe.ValidationError, "Only Label and Enabled"):
					set_value(credential.doctype, credential.name, field, value)
				self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, field), stored)
		for field, value in (
			("sign_count", 5),
			("sign_count", 11),
			("uv_initialized", 1),
			("flagged", 1),
			("flagged_reason", "cleared"),
			("last_used_ip", "203.0.113.9"),
		):
			with self.subTest(field=field, value=value):
				stored = frappe.db.get_value(credential.doctype, credential.name, field)
				set_value(credential.doctype, credential.name, field, value)
				self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, field), stored)

		set_value(credential.doctype, credential.name, "label", "Renamed")
		set_value(credential.doctype, credential.name, "enabled", 0)
		self.assertEqual(
			frappe.db.get_value(credential.doctype, credential.name, ["label", "enabled"]), ("Renamed", 0)
		)
		frappe.db.set_value(credential.doctype, credential.name, {"sign_count": 11, "flagged": 1})
		self.assertEqual(
			frappe.db.get_value(credential.doctype, credential.name, ["sign_count", "flagged"]), (11, 1)
		)

	def _use(self, name: str, sign_count: int) -> None:
		"""One verified use of the passkey, recorded as a sign-in records it. The address is
		restored, never deleted: later code (an Activity Log insert, say) reads it."""
		previous = getattr(frappe.local, "request_ip", None)
		frappe.local.request_ip = "203.0.113.7"
		try:
			ceremony.advance_credential(
				name, frappe._dict(new_sign_count=sign_count, backup_state=True), values={"uv_initialized": 1}
			)
		finally:
			frappe.local.request_ip = previous

	def _save_from_form(self, opened: str, **changes) -> None:
		"""Post the document back as the Desk form does: the JSON it loaded, with the user's edits,
		in a request's response (savedocs appends the saved document to its ``docs``)."""
		from frappe.desk.form.save import savedocs

		with patch.object(frappe.local, "response", frappe._dict(docs=[])):
			savedocs(json.dumps({**json.loads(opened), **changes}), "Save")

	def test_a_form_opened_before_the_passkeys_latest_use_still_saves(self):
		"""The app's writes after a use don't change ``modified``, so core lets the stale form save;
		the fields it wrote keep their newer stored values."""
		user = make_user(self)
		make_credential(user)  # another enabled passkey, so a disable isn't the last one
		credential = make_credential(user, sign_count=10)
		self._use(credential.name, 11)
		fields = ["sign_count", "backup_state", "uv_initialized", "last_used_at", "last_used_ip", "flagged"]
		for sign_count, change in ((12, {"label": "Renamed"}), (13, {"enabled": 0})):
			with self.subTest(change=change):
				opened = frappe.get_doc(credential.doctype, credential.name).as_json()
				self._use(credential.name, sign_count)  # while the form is open
				frappe.db.set_value(
					credential.doctype,
					credential.name,
					{"flagged": 1, "flagged_reason": "sign_count_regression"},
					update_modified=False,
				)
				stored = frappe.db.get_value(credential.doctype, credential.name, fields, as_dict=True)
				self._save_from_form(opened, **change)
				saved = frappe.db.get_value(
					credential.doctype, credential.name, [*fields, *change], as_dict=True
				)
				self.assertEqual({field: saved[field] for field in fields}, stored)
				self.assertEqual({field: saved[field] for field in change}, change)

	def test_a_form_save_still_refuses_a_changed_identity_field(self):
		credential = make_credential(make_user(self), sign_count=10)
		self._use(credential.name, 11)
		opened = frappe.get_doc(credential.doctype, credential.name).as_json()
		for field, value in (("public_key", "tampered-public-key"), ("transports", '["nfc"]')):
			with self.subTest(field=field):
				with self.assertRaisesRegex(frappe.ValidationError, "Only Label and Enabled"):
					self._save_from_form(opened, label="Renamed", **{field: value})
		self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, "label"), "Test Passkey")


class TestCredentialCustomField(PasskeyTestCase):
	"""A custom field isn't the app's, so a save may change it."""

	FIELDNAME = "passkey_test_asset_tag"

	def _in_migrate(self, function, *args, **kwargs):
		"""As another app's fixture arrives: outside a migrate, core refuses any custom field on this
		DocType (it has a hidden, mandatory field, Credential ID SHA-256)."""
		previous, frappe.flags.in_migrate = frappe.flags.in_migrate, True
		try:
			return function(*args, **kwargs)
		finally:
			frappe.flags.in_migrate = previous

	def _remove_custom_field(self, name: str) -> None:
		"""Core keeps the column when a Custom Field goes, and the class-end rollback would bring
		the row back: drop the column, which commits the delete."""
		self._in_migrate(frappe.delete_doc, "Custom Field", name, force=True, ignore_permissions=True)
		frappe.db.sql_ddl(f"ALTER TABLE `tabWebAuthn Credential` DROP COLUMN `{self.FIELDNAME}`")
		frappe.clear_cache(doctype="WebAuthn Credential")

	def test_a_custom_field_saves(self):
		from frappe.custom.doctype.custom_field.custom_field import create_custom_field

		# Its table change commits, so the field comes first and goes last.
		field = self._in_migrate(
			create_custom_field,
			"WebAuthn Credential",
			{"fieldname": self.FIELDNAME, "label": "Asset Tag", "fieldtype": "Data"},
		)
		self.addCleanup(self._remove_custom_field, field.name)
		credential = make_credential(make_user(self))
		credential.set(self.FIELDNAME, "LAPTOP-7")
		credential.save()
		self.assertEqual(frappe.db.get_value(credential.doctype, credential.name, self.FIELDNAME), "LAPTOP-7")


class TestWebAuthnUserHandle(PasskeyTestCase):
	def setUp(self):
		super().setUp()
		arrange_mode_floor(self)

	def test_handle_identity_is_immutable(self):
		handle = make_handle(make_user(self))

		handle.handle = "tampered-handle-value"
		self.assertRaises(frappe.ValidationError, handle.save)

		handle.reload()
		handle.user = make_user(self)
		self.assertRaises(frappe.ValidationError, handle.save)

	def test_passkey_only_login_requires_enabled_credential(self):
		user = make_user(self)
		handle = make_handle(user)

		# no credential at all → refused
		handle.passkey_only_login = 1
		self.assertRaises(frappe.ValidationError, handle.save)

		# a disabled credential does not count
		credential = make_credential(user, enabled=0)
		handle.reload()
		handle.passkey_only_login = 1
		self.assertRaises(frappe.ValidationError, handle.save)

		# an enabled credential satisfies the floor
		credential.reload()
		credential.enabled = 1
		credential.save()
		handle.reload()
		handle.passkey_only_login = 1
		handle.save()
		self.assertTrue(frappe.db.get_value("WebAuthn User Handle", handle.name, "passkey_only_login"))

	def test_floor_binds_at_insert_too(self):
		user = make_user(self)
		self.assertRaises(frappe.ValidationError, make_handle, user, passkey_only_login=1)

	def test_handle_delete_requires_removing_all_credentials(self):
		arrange_clean_login_policy(self)
		for enabled in (1, 0):
			with self.subTest(enabled=enabled):
				user = make_user(self)
				handle = make_handle(user)
				credential = make_credential(user, enabled=enabled)
				with self.assertRaisesRegex(frappe.ValidationError, "Remove this user's passkeys"):
					frappe.delete_doc("WebAuthn User Handle", handle.name, force=1, ignore_permissions=True)
				self.assertTrue(frappe.db.exists("WebAuthn User Handle", handle.name))
				self.assertTrue(frappe.db.exists("WebAuthn Credential", credential.name))
				credential.delete(ignore_permissions=True)
				handle.delete(ignore_permissions=True)
				self.assertFalse(frappe.db.exists("WebAuthn User Handle", handle.name))

	def test_user_trash_cascades(self):
		user = make_user(self)
		make_credential(user)
		make_credential(user, enabled=0)
		make_handle(user)
		default_keys = (
			f"{user}_passkey_nudge",
			f"{user}_passkey_enforce",
			f"{user}_passkey_incapable_notified",
		)
		for key in default_keys:
			frappe.db.set_default(key, "sentinel", parent=DEFAULTS_PARENT)
			self.assertEqual(boot.get_default_value(key), "sentinel")

		frappe.delete_doc("User", user, force=1, ignore_permissions=True)

		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))
		self.assertFalse(frappe.db.exists("WebAuthn User Handle", {"user": user}))
		for key in default_keys:
			self.assertIsNone(boot.get_default_value(key))


class TestImpersonatedSessionDocTypeWrites(PasskeyTestCase):
	"""The Desk form, list delete, ``frappe.client`` and ``/api/resource`` all write through
	these controllers, so an impersonated session is read-only there too."""

	def setUp(self):
		super().setUp()
		arrange_mode_floor(self)

	def test_credential_and_handle_writes_are_refused_while_impersonating(self):
		arrange_clean_login_policy(self)
		user = make_user(self)
		laptop = make_credential(user, label="Laptop")
		make_credential(user, label="Phone")
		handle = make_handle(user)

		def rename():
			doc = frappe.get_doc("WebAuthn Credential", laptop.name)
			doc.label = "Renamed"
			doc.save()

		def set_passkey_only():
			doc = frappe.get_doc("WebAuthn User Handle", handle.name)
			doc.passkey_only_login = 1
			doc.save()

		def delete_credential():
			frappe.delete_doc("WebAuthn Credential", laptop.name)

		def delete_handle():
			frappe.delete_doc("WebAuthn User Handle", handle.name)

		self.impersonate()
		for write in (rename, set_passkey_only, delete_credential, delete_handle):
			with self.subTest(write=write.__name__), self.assertRaises(ImpersonatedSessionRefused):
				write()
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", laptop.name, "label"), "Laptop")
		self.assertEqual(frappe.db.get_value("WebAuthn User Handle", handle.name, "passkey_only_login"), 0)

		frappe.session.data.pop("impersonated_by")
		rename()
		set_passkey_only()
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", laptop.name, "label"), "Renamed")
		self.assertEqual(frappe.db.get_value("WebAuthn User Handle", handle.name, "passkey_only_login"), 1)
		delete_credential()  # "Phone" survives the last-passkey guard
		handle.reload()
		handle.passkey_only_login = 0
		handle.save()
		for name in frappe.get_all("WebAuthn Credential", filters={"user": user}, pluck="name"):
			frappe.delete_doc("WebAuthn Credential", name)
		delete_handle()
		self.assertFalse(frappe.db.exists("WebAuthn Credential", laptop.name))
		self.assertFalse(frappe.db.exists("WebAuthn User Handle", handle.name))


class TestPasskeySettingsVersionLog(PasskeyTestCase):
	def test_settings_save_records_who_changed_which_value(self):
		fieldname = "passkey_2fa_allow_otp_fallback"
		old = cint(frappe.db.get_single_value("Passkey Settings", fieldname))
		keep_settings(self)
		versions = {"ref_doctype": "Passkey Settings", "docname": "Passkey Settings"}
		before = set(frappe.get_all("Version", filters=versions, pluck="name"))

		doc = frappe.get_doc("Passkey Settings")
		doc.set(fieldname, 1 - old)
		doc.save(ignore_version=False)  # under tests Frappe skips Version rows unless told not to

		added = [
			version
			for version in frappe.get_all("Version", filters=versions, fields=["name", "owner", "data"])
			if version.name not in before
		]
		self.assertEqual(len(added), 1)
		self.assertEqual(added[0].owner, frappe.session.user)
		changed = {row[0]: row[1:] for row in json.loads(added[0].data)["changed"]}
		self.assertEqual([cint(value) for value in changed[fieldname]], [old, 1 - old])
