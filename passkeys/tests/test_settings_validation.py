# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""What a Passkey Settings save accepts and refuses: enabling a mode (webauthn, RP ID,
origins, encryption key), the second-factor floor, numeric bounds and the passkey-only guard."""

import re
from unittest.mock import patch

import frappe
from frappe.utils import cint

from passkeys.errors import ImpersonatedSessionRefused
from passkeys.tests.compat import (
	arrange_mode_floor,
	arrange_settings,
	keep_settings,
)
from passkeys.tests.factories import make_credential, make_handle, make_user
from passkeys.tests.test_doctypes import PasskeyTestCase


class TestPasskeySettingsValidation(PasskeyTestCase):
	def setUp(self):
		super().setUp()
		keep_settings(self)
		keep_settings(self, "enable_two_factor_auth", "disable_user_pass_login", doctype="System Settings")
		self._conf_host_name = frappe.local.conf.get("host_name")
		self._conf_developer_mode = frappe.local.conf.get("developer_mode")
		self._conf_encryption_key = frappe.local.conf.get("encryption_key")

	def tearDown(self):
		frappe.local.conf["host_name"] = self._conf_host_name
		frappe.local.conf["developer_mode"] = self._conf_developer_mode
		frappe.local.conf["encryption_key"] = self._conf_encryption_key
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
		arrange_settings(self, passkey_rp_id="ex<ample.com")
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
				arrange_settings(self, login_with_passkey=1, passkey_rp_id=rp_id, passkey_origins=origin)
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
		arrange_settings(self, doctype="System Settings", enable_two_factor_auth=0)
		doc = self._settings(
			passkey_as_second_factor=1,
			passkey_rp_id="example.com",
			passkey_origins="https://example.com",
		)
		self.assertRaises(frappe.ValidationError, doc.save)

		arrange_settings(self, doctype="System Settings", enable_two_factor_auth=1)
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

	def test_second_factor_only_is_rejected_when_password_login_is_disabled(self):
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)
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
		arrange_mode_floor(self)
		user = make_user(self)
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
