# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""P1 battery: DocType schemas, validator guards, Passkey Settings policy."""

import json
import re
from pathlib import Path
from unittest.mock import patch

import frappe
from frappe.model import display_fieldtypes
from frappe.utils import cint

from passkeys import boot
from passkeys.errors import ImpersonatedSessionRefused
from passkeys.install import DEFAULTS_PARENT
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	arrange_clean_login_policy,
	flush_settings_cache,
)
from passkeys.tests.factories import make_credential, make_handle, make_user


class PasskeyTestCase(PinnedSiteRp, IntegrationTestCase):
	def make_user(self) -> str:
		user = make_user()
		self.addCleanup(
			delete_fixture, "User", user, force=1, ignore_permissions=True, delete_permanently=True
		)
		return user

	def enable_passkey_login_mode(self) -> None:
		"""Establish the production invariant required by passkey-only handles."""
		previous = frappe.db.get_single_value("Passkey Settings", "login_with_passkey")
		self.addCleanup(
			frappe.db.set_single_value,
			"Passkey Settings",
			"login_with_passkey",
			previous or 0,
		)
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 1)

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

	def test_settings_tabs_match_the_form_layout(self):
		meta = frappe.get_meta("Passkey Settings")
		expected_order = (
			"login_modes_tab",
			"login_modes_section",
			"login_with_passkey",
			"passkey_as_second_factor",
			"passkey_2fa_allow_otp_fallback",
			"relying_party_tab",
			"relying_party_section",
			"passkey_rp_id",
			"passkey_origins",
			"resolved_rp_html",
			"mobile_apps_section",
			"passkey_app_origins",
			"passkey_android_package_name",
			"passkey_android_cert_fingerprints",
			"column_break_mobile",
			"passkey_ios_team_id",
			"passkey_ios_bundle_id",
			"enrollment_tab",
			"enrollment_section",
			"passkey_enforce_privileged_always",
			"passkey_enforce_scope",
			"passkey_enforce_roles",
			"passkey_enforce_after",
			"passkey_everyone_else",
			"enforcement_section",
			"passkey_enforce_grace_logins",
			"passkey_enforce_incapable",
			"prompts_section",
			"passkey_nudge_max_prompts",
			"passkey_nudge_cooldown_days",
			"passkey_conditional_create",
			"security_tab",
			"security_section",
			"passkey_sign_count_hard_fail",
			"passkey_max_per_user",
			"column_break_policy",
			"passkey_reauth_window",
			"passkey_allow_first_enrollment_on_external_login",
			"notifications_tab",
			"notifications_section",
			"passkey_notify_on_change",
			"passkey_notify_password_fallback",
			"passkey_notify_password_login",
		)
		self.assertEqual(tuple(field.fieldname for field in meta.fields), expected_order)
		self.assertEqual(
			[
				(meta.get_field(fieldname).fieldtype, meta.get_field(fieldname).label)
				for fieldname in expected_order
				if fieldname.endswith("_tab")
			],
			[
				("Tab Break", "Login Modes"),
				("Tab Break", "Relying Party"),
				("Tab Break", "Enrollment"),
				("Tab Break", "Security"),
				("Tab Break", "Notifications"),
			],
		)
		# The System Managers rule comes before the scope it adds to, so a default site doesn't
		# read "No one" while System Managers are required.
		self.assertEqual(meta.get_field("passkey_enforce_scope").label, "Also require a passkey from")
		self.assertEqual(meta.get_field("mobile_apps_section").label, "Mobile Apps")
		self.assertEqual(meta.get_field("enforcement_section").label, "When a passkey is required")
		self.assertEqual(meta.get_field("prompts_section").label, "Prompts")
		self.assertEqual(
			meta.get_field("passkey_notify_password_login").label, "Log password sign-ins by passkey holders"
		)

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
		user = self.make_user()
		credential = make_credential(user)
		other_user = self.make_user()
		with self.assertRaises((frappe.UniqueValidationError, frappe.DuplicateEntryError)):
			make_credential(other_user, credential_id_sha256=credential.credential_id_sha256)

	def test_label_is_sanitized_and_capped(self):
		user = self.make_user()
		credential = make_credential(user, label="<script>alert(1)</script>My Key")
		self.assertNotIn("<", credential.label)
		self.assertIn("My Key", credential.label)

		credential.label = "x" * 400
		credential.save()
		self.assertEqual(len(credential.label), 140)

	def test_backup_eligible_is_write_once(self):
		credential = make_credential(self.make_user())
		credential.backup_eligible = 1
		self.assertRaises(frappe.ValidationError, credential.save)

	def test_credential_identity_is_immutable_but_runtime_updates_still_work(self):
		credential = make_credential(self.make_user(), label="Original", sign_count=3)
		for field, value in (
			("user", self.make_user()),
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

	def test_sign_count_never_regresses(self):
		credential = make_credential(self.make_user(), sign_count=10)
		credential.sign_count = 5
		self.assertRaises(frappe.ValidationError, credential.save)

		credential.reload()
		credential.sign_count = 11
		credential.save()
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", credential.name, "sign_count"), 11)


class TestWebAuthnUserHandle(PasskeyTestCase):
	def setUp(self):
		super().setUp()
		self.enable_passkey_login_mode()

	def test_handle_identity_is_immutable(self):
		handle = make_handle(self.make_user())

		handle.handle = "tampered-handle-value"
		self.assertRaises(frappe.ValidationError, handle.save)

		handle.reload()
		handle.user = self.make_user()
		self.assertRaises(frappe.ValidationError, handle.save)

	def test_passkey_only_login_requires_enabled_credential(self):
		user = self.make_user()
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
		user = self.make_user()
		self.assertRaises(frappe.ValidationError, make_handle, user, passkey_only_login=1)

	def test_handle_delete_requires_removing_all_credentials(self):
		arrange_clean_login_policy(self)
		for enabled in (1, 0):
			with self.subTest(enabled=enabled):
				user = self.make_user()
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
		user = self.make_user()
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
		self.enable_passkey_login_mode()

	def test_credential_and_handle_writes_are_refused_while_impersonating(self):
		arrange_clean_login_policy(self)
		user = self.make_user()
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


class TestPasskeySettingsValidation(PasskeyTestCase):
	def setUp(self):
		super().setUp()
		self._snapshot = frappe.db.get_singles_dict("Passkey Settings")
		self._two_factor_auth = frappe.db.get_single_value("System Settings", "enable_two_factor_auth")
		self._disable_user_pass_login = frappe.db.get_single_value(
			"System Settings", "disable_user_pass_login"
		)
		self._conf_host_name = frappe.local.conf.get("host_name")
		self._conf_developer_mode = frappe.local.conf.get("developer_mode")
		self._conf_encryption_key = frappe.local.conf.get("encryption_key")

	def tearDown(self):
		from frappe.utils import cint

		for field in ("login_with_passkey", "passkey_as_second_factor"):
			frappe.db.set_single_value("Passkey Settings", field, cint(self._snapshot.get(field)))
		for field in ("passkey_rp_id", "passkey_origins", "passkey_app_origins"):
			frappe.db.set_single_value("Passkey Settings", field, self._snapshot.get(field) or "")
		frappe.db.set_single_value(
			"Passkey Settings", "passkey_reauth_window", self._snapshot.get("passkey_reauth_window")
		)
		frappe.local.conf["host_name"] = self._conf_host_name
		frappe.local.conf["developer_mode"] = self._conf_developer_mode
		frappe.local.conf["encryption_key"] = self._conf_encryption_key
		frappe.db.set_single_value("System Settings", "enable_two_factor_auth", cint(self._two_factor_auth))
		frappe.db.set_single_value(
			"System Settings", "disable_user_pass_login", cint(self._disable_user_pass_login)
		)
		super().tearDown()

	def _settings(self, **values):
		doc = frappe.get_doc("Passkey Settings")
		doc.update(values)
		return doc

	def test_enable_requires_resolvable_rp_id(self):
		frappe.local.conf["host_name"] = None
		doc = self._settings(login_with_passkey=1, passkey_rp_id="")
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_rp_id_resolves_from_host_name(self):
		from passkeys import policy

		frappe.local.conf["host_name"] = "https://site.example.com"
		doc = self._settings(login_with_passkey=1, passkey_rp_id="", passkey_origins="")
		self.assertEqual(policy.resolve_rp_id(doc), "site.example.com")
		doc.save()
		self.assertTrue(frappe.db.get_single_value("Passkey Settings", "login_with_passkey"))

	def test_explicit_rp_id_must_be_bare_host(self):
		doc = self._settings(login_with_passkey=1, passkey_rp_id="https://example.com")
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_the_rp_id_must_be_a_host_name(self):
		"""The RP ID is shown in dialogs and messages. The RP-change impact check refuses one that
		isn't a host name before any dialog opens; a stored one turns passkeys off, never throws."""
		from passkeys import policy, rp_admin

		for char in "&<>\"'":
			with self.subTest(char=char):
				self.assertRaises(frappe.ValidationError, policy.validate_rp_id_shape, f"ex{char}ample.com")
				self.assertRaises(frappe.ValidationError, rp_admin.rp_id_change_impact, f"ex{char}ample.com")
		for rp_id, resolved in (
			("example.com", "example.com"),
			("Login.My-Site.example", "login.my-site.example"),
			("xn--bcher-kva.example", "xn--bcher-kva.example"),
			("bücher.example", "xn--bcher-kva.example"),
			("test_site", "test_site"),
			("localhost", "localhost"),
			("127.0.0.1", "127.0.0.1"),
			("example.com.", "example.com."),
		):
			with self.subTest(rp_id=rp_id):
				policy.validate_rp_id_shape(rp_id)
				self.assertEqual(policy.resolve_rp_id({"passkey_rp_id": rp_id}), resolved)
		policy.validate_rp_id_shape("")  # blank: host_name decides
		for rp_id in (
			".example.com",
			"example..com",
			"*.example.com",
			"ex ample.com",
			"a%20b.com",
			"10.0.0.5",
			"example.123",
			"::1",
			"[::1]",
			"https://example.com",
			"example.com:8443",
			"example.com/path",
			"ex<ample.com",
		):
			with self.subTest(rp_id=rp_id):
				self.assertRaises(frappe.ValidationError, policy.validate_rp_id_shape, rp_id)
				self.assertIsNone(policy.resolve_rp_id({"passkey_rp_id": rp_id}))

	def test_an_rp_id_change_is_checked_with_both_modes_off(self):
		"""Even with no origins to check. A stored one doesn't block a save that leaves it alone."""
		frappe.local.conf["host_name"] = None
		doc = self._settings(
			login_with_passkey=0,
			passkey_as_second_factor=0,
			passkey_rp_id="ex<ample.com",
			passkey_origins="",
			passkey_app_origins="",
		)
		self.assertRaisesRegex(frappe.ValidationError, "Passkey RP ID must be", doc.save)
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "ex<ample.com")
		self._settings(login_with_passkey=0, passkey_as_second_factor=0, passkey_reauth_window=120).save()

	def test_enable_refuses_without_webauthn(self):
		doc = self._settings(
			login_with_passkey=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		with patch("passkeys.policy.webauthn_available", return_value=False):
			self.assertRaises(frappe.ValidationError, doc.save)

	def test_explicit_rp_id_does_not_implicitly_trust_its_apex(self):
		frappe.local.conf["host_name"] = "https://other.test"
		doc = self._settings(login_with_passkey=1, passkey_rp_id="example.com", passkey_origins="")
		with self.assertRaises(frappe.ValidationError):
			doc.save()

	def test_origins_must_be_https(self):
		doc = self._settings(
			login_with_passkey=1, passkey_rp_id="example.com", passkey_origins="http://sub.example.com"
		)
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_origin_must_be_exact_origin_without_userinfo_or_path(self):
		for origin in ("https://user@example.com", "https://example.com/"):
			with self.subTest(origin=origin):
				doc = self._settings(
					login_with_passkey=1,
					passkey_rp_id="example.com",
					passkey_origins=origin,
				)
				with self.assertRaises(frappe.ValidationError):
					doc.save()

	def test_invalid_origins_are_rejected_with_both_modes_off(self):
		frappe.local.conf["host_name"] = None
		for values in (
			{"passkey_origins": "https://example.com/path", "passkey_app_origins": ""},
			{"passkey_origins": "", "passkey_app_origins": "android:apk-key-hash:bad"},
		):
			with self.subTest(values=values):
				doc = self._settings(
					login_with_passkey=0,
					passkey_as_second_factor=0,
					passkey_rp_id="",
					**values,
				)
				with self.assertRaises(frappe.ValidationError):
					doc.save()

	def test_valid_origins_save_with_both_modes_off_and_no_rp_id(self):
		frappe.local.conf["host_name"] = None
		doc = self._settings(
			login_with_passkey=0,
			passkey_as_second_factor=0,
			passkey_rp_id="",
			passkey_origins="https://example.com",
			passkey_app_origins=f"android:apk-key-hash:{'A' * 43}",
		)
		doc.save()

	def test_stored_origin_never_blocks_saving_with_both_modes_off(self):
		"""A site config change can leave a stored origin invalid: http://localhost once
		developer_mode is off, or an origin outside a new host_name's RP scope. Turning passkeys
		off and saving with both modes off still work; editing the origins or enabling is refused."""
		cases = (
			(
				"localhost",
				"http://localhost:8000",
				{"developer_mode": 0, "host_name": None},
				"must use HTTPS",
			),
			("", "https://app.old.example", {"host_name": "https://new.example"}, "cannot use RP ID"),
		)
		for rp_id, origin, conf, refusal in cases:
			with self.subTest(origin=origin):
				frappe.db.set_single_value(
					"Passkey Settings",
					{"login_with_passkey": 1, "passkey_rp_id": rp_id, "passkey_origins": origin},
				)
				frappe.local.conf.update(conf)

				self._settings(login_with_passkey=0, passkey_as_second_factor=0).save()
				self.assertFalse(cint(frappe.db.get_single_value("Passkey Settings", "login_with_passkey")))
				self._settings(passkey_reauth_window=120).save()
				self.assertEqual(
					cint(frappe.db.get_single_value("Passkey Settings", "passkey_reauth_window")), 120
				)

				self.assertRaisesRegex(
					frappe.ValidationError, refusal, self._settings(passkey_origins=origin + "\n").save
				)
				app_origin = "android:apk-key-hash:" + "a" * 43
				self.assertRaisesRegex(
					frappe.ValidationError, refusal, self._settings(passkey_app_origins=app_origin).save
				)
				self.assertRaisesRegex(
					frappe.ValidationError, refusal, self._settings(login_with_passkey=1).save
				)

	def test_localhost_origin_only_under_developer_mode(self):
		frappe.local.conf["host_name"] = None
		frappe.local.conf["developer_mode"] = 0
		doc = self._settings(
			login_with_passkey=1, passkey_rp_id="localhost", passkey_origins="http://localhost:8000"
		)
		self.assertRaises(frappe.ValidationError, doc.save)

		frappe.local.conf["developer_mode"] = 1
		doc = self._settings(
			login_with_passkey=1, passkey_rp_id="localhost", passkey_origins="http://localhost:8000"
		)
		doc.save()

	def test_localhost_origin_must_still_match_rp_scope(self):
		frappe.local.conf["developer_mode"] = 1
		doc = self._settings(
			login_with_passkey=1, passkey_rp_id="example.com", passkey_origins="http://localhost:8000"
		)
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_enable_requires_site_encryption_key(self):
		frappe.local.conf["encryption_key"] = None
		doc = self._settings(
			login_with_passkey=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		self.assertRaisesRegex(frappe.ValidationError, "encryption_key", doc.save)

	def test_origin_outside_rp_scope_is_refused(self):
		doc = self._settings(
			login_with_passkey=1, passkey_rp_id="example.com", passkey_origins="https://evil.test"
		)
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_subdomain_origin_with_port_is_allowed(self):
		doc = self._settings(
			login_with_passkey=1,
			passkey_rp_id="example.com",
			passkey_origins="https://sub.example.com:8443",
		)
		doc.save()

	def test_second_factor_requires_core_two_factor_auth(self):
		frappe.db.set_single_value("System Settings", "enable_two_factor_auth", 0)
		doc = self._settings(
			passkey_as_second_factor=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		self.assertRaises(frappe.ValidationError, doc.save)

		frappe.db.set_single_value("System Settings", "enable_two_factor_auth", 1)
		doc = self._settings(
			passkey_as_second_factor=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		doc.save()

	def test_impersonated_session_cannot_save_settings_or_scope_roles(self):
		doc = self._settings(
			login_with_passkey=0, passkey_as_second_factor=0, passkey_origins="", passkey_app_origins=""
		)
		doc.append("passkey_enforce_roles", {"role": "System Manager"})
		doc.save()
		row = doc.passkey_enforce_roles[-1].name
		window = cint(doc.passkey_reauth_window)

		# A standalone row write (frappe.client.save, a REST delete) skips the parent's validate.
		writes = {
			"settings": lambda: self._settings(passkey_reauth_window=window + 60).save(),
			"role row save": lambda: frappe.get_doc("Passkey Enforcement Role", row).save(),
			"role row delete": lambda: frappe.delete_doc("Passkey Enforcement Role", row),
		}
		self.impersonate()
		for write, call in writes.items():
			with self.subTest(write=write), self.assertRaises(ImpersonatedSessionRefused):
				call()
		self.assertEqual(
			frappe.db.get_single_value("Passkey Settings", "passkey_reauth_window", cache=False), window
		)
		self.assertTrue(frappe.db.exists("Passkey Enforcement Role", row))

		frappe.session.data.pop("impersonated_by")
		for call in writes.values():
			call()
		self.assertEqual(
			frappe.db.get_single_value("Passkey Settings", "passkey_reauth_window", cache=False), window + 60
		)
		self.assertFalse(frappe.db.exists("Passkey Enforcement Role", row))

	def test_numeric_settings_reject_out_of_range_and_accept_boundaries(self):
		bounds = {
			"passkey_max_per_user": (1, 100),
			"passkey_nudge_cooldown_days": (0, 365),
			"passkey_nudge_max_prompts": (0, 100),
			"passkey_enforce_grace_logins": (0, 100),
			"passkey_reauth_window": (1, 3600),
		}
		for fieldname in bounds:
			self.addCleanup(
				frappe.db.set_single_value, "Passkey Settings", fieldname, self._snapshot.get(fieldname)
			)
		for fieldname, (minimum, maximum) in bounds.items():
			for value in (minimum - 1, maximum + 1, minimum, maximum):
				with self.subTest(fieldname=fieldname, value=value):
					doc = self._settings(
						login_with_passkey=0,
						passkey_as_second_factor=0,
						passkey_origins="",
						passkey_app_origins="",
						**{fieldname: value},
					)
					if value < minimum or value > maximum:
						label = frappe.get_meta("Passkey Settings").get_label(fieldname)
						with self.assertRaisesRegex(
							frappe.ValidationError,
							re.escape(f"'{label}' must be between {minimum} and {maximum}."),
						):
							doc.save()
					else:
						doc.save()
						self.assertEqual(
							cint(frappe.db.get_single_value("Passkey Settings", fieldname)), value
						)

	def test_negative_reauth_window_is_rejected(self):
		doc = self._settings(
			login_with_passkey=0,
			passkey_as_second_factor=0,
			passkey_origins="",
			passkey_app_origins="",
			passkey_reauth_window=-1,
		)
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_second_factor_only_is_rejected_when_password_login_is_disabled(self):
		frappe.db.set_single_value("System Settings", "disable_user_pass_login", 1)
		doc = self._settings(
			login_with_passkey=0,
			passkey_as_second_factor=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		self.assertRaises(frappe.ValidationError, doc.save)

	def test_disable_guard_protects_passkey_only_users(self):
		"""Generalized guard: a save leaving no passkey-capable
		mode while flagged users exist is refused; the message lists them."""
		self.enable_passkey_login_mode()
		user = self.make_user()
		make_credential(user)
		make_handle(user, passkey_only_login=1)

		doc = self._settings(login_with_passkey=0, passkey_as_second_factor=0)
		with self.assertRaises(frappe.ValidationError) as ctx:
			doc.save()
		self.assertIn(user, str(ctx.exception))

		# keeping one passkey-capable mode on: the save proceeds
		doc = self._settings(
			login_with_passkey=1,
			passkey_as_second_factor=0,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		doc.save()

		# clearing the flag unblocks the all-off save
		frappe.db.set_value("WebAuthn User Handle", {"user": user}, "passkey_only_login", 0)
		doc = self._settings(login_with_passkey=0, passkey_as_second_factor=0)
		doc.save()


class TestPasskeySettingsVersionLog(PasskeyTestCase):
	def test_settings_save_records_who_changed_which_value(self):
		fieldname = "passkey_2fa_allow_otp_fallback"
		old = cint(frappe.db.get_single_value("Passkey Settings", fieldname))
		self.addCleanup(flush_settings_cache)
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", fieldname, old)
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
