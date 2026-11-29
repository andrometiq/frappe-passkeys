# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Operational RP scope, provenance and usable-credential census."""

from unittest.mock import patch

import frappe

from passkeys import ceremony, policy
from passkeys.errors import CeremonyExpired
from passkeys.tests.compat import IntegrationTestCase, PinnedSiteRp, flush_settings_cache
from passkeys.tests.factories import make_credential, make_user


class RpScopeTest(PinnedSiteRp, IntegrationTestCase):
	def test_operational_origins(self):
		app = "android:apk-key-hash:" + "a" * 43
		with patch.dict(frappe.conf, {"host_name": "https://outside.test", "developer_mode": 0}):
			for origins, apps, expected in (
				("", "", None),
				("https://example.com", "", "example.com"),
				("http://example.com", "", None),
				("https://outside.test", "", None),
				("https://[broken", "", None),
				("https://example.com/path", "", None),
				("", app, "example.com"),
				("", "android:apk-key-hash:bad", None),
			):
				with self.subTest(origins=origins, apps=apps):
					settings = frappe._dict(
						passkey_rp_id=" Example.COM ", passkey_origins=origins, passkey_app_origins=apps
					)
					self.assertEqual(policy.get_site_rp_id(settings), expected)

	def test_the_ceremony_trusts_a_stored_origin_only_when_a_save_would_accept_it(self):
		"""A line saved before a config change made it invalid, or written straight to the database,
		never reaches the engine's allow-list; nor does a Trusted App Origins line a save refuses."""
		app = "android:apk-key-hash:" + "a" * 43
		apps = f"{app}\nhttps://evil.example.com\nandroid:apk-key-hash:short"
		refused = (
			"https://evil.test\nhttps://*.example.com\nhttps://example.com/path\nhttp://login.example.com"
		)
		local = "https://localhost\nhttp://localhost:8000"
		for rp_id, origins, developer_mode, expected in (
			("example.com", f"https://login.example.com\n{refused}", 1, ["https://login.example.com"]),
			("localhost", local, 0, ["https://localhost"]),
			("localhost", local, 1, ["https://localhost", "http://localhost:8000"]),
		):
			with self.subTest(rp_id=rp_id, developer_mode=developer_mode):
				settings = frappe._dict(passkey_origins=origins, passkey_app_origins=apps)
				with patch.dict(frappe.conf, {"host_name": "", "developer_mode": developer_mode}):
					self.assertEqual(policy.resolve_expected_origins(settings, rp_id), [*expected, app])

	def test_a_refused_origin_is_named_as_it_was_typed(self):
		settings = frappe._dict(passkey_origins="https://login.example.com\nHTTPS://Evil.TEST:443")
		with patch.dict(frappe.conf, {"host_name": ""}), self.assertRaises(frappe.ValidationError) as refused:
			policy.validate_origins(settings, "example.com")
		self.assertIn("HTTPS://Evil.TEST:443 cannot use RP ID", str(refused.exception))

	def test_the_host_name_fallback_is_a_host_name(self):
		"""Through the origins' IDNA path, so a Unicode host_name's own origin is in scope; never an
		error on read."""
		for host_name, rp_id, site_origin in (
			("https://Bücher.example", "xn--bcher-kva.example", "https://xn--bcher-kva.example"),
			("http://test_site:8000", "test_site", "http://test_site:8000"),
			# Spaces around the value and one trailing slash are tolerated, a space before it too:
			# 15.0.10 and 16.0.10 trusted this origin, and it is the typed host.
			("example.com /", "example.com", "https://example.com"),
			("https://example.com\u00a0/", "example.com", "https://example.com"),
			("https://10.0.0.5", None, None),
			("https://[broken", None, None),
			("https://[v1.example.com]", None, None),  # urlsplit drops the brackets
			("https://[example.com]", None, None),  # so does Python before 3.11.4
			(8000, None, None),  # not text: as if unset
			(["https://example.com"], None, None),
			# A tab inside: urlsplit would drop it and read example.com.
			("https://exa\tmple.com", None, None),
			# Not a site origin, but its host is a host name: the RP ID, as in 15.0.10 and 16.0.10.
			("https://user@example.com", "example.com", None),
			("https://example.com/path", "example.com", None),
			("https://erp.example.com:8443/desk", "erp.example.com", None),
			("ftp://example.com", "example.com", None),
			("//example.com", "example.com", None),
			("https://10.0.0.5/desk", None, None),
			("https://[example.com]/desk", None, None),
			("https:example.com", None, None),  # no "//": the netloc's port is not a number
			# A browser reads a backslash as "/", so its host ends there; urlsplit reads on.
			("https://a.example\\@b.example/x", None, None),
			("https://a.example\\b.example", None, None),
		):
			with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
				self.assertEqual(policy.resolve_rp_id({}), rp_id)
				self.assertEqual(policy.resolve_site_origin(rp_id or ""), site_origin)

	def test_a_host_name_with_a_path_or_user_name_gives_the_rp_id_at_save_and_sign_in(self):
		"""16.0.10 took the RP ID from such a host_name's host; it still does. Its origin isn't the
		site's, so a listed Passkey Origins line is what keeps passkeys on, at save and at sign-in."""
		enabled = frappe.db.get_single_value("Passkey Settings", "login_with_passkey")
		self.addCleanup(flush_settings_cache)
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", "login_with_passkey", enabled or 0)
		for host_name in ("https://erp.example.com/desk", "https://admin@erp.example.com"):
			with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
				settings = frappe.get_doc("Passkey Settings")
				settings.update({"passkey_rp_id": "", "passkey_origins": "", "login_with_passkey": 1})
				with self.assertRaises(frappe.ValidationError) as refused:
					settings.save(ignore_permissions=True)
				self.assertIn("Configure at least one exact passkey origin", str(refused.exception))
				self.assertIsNone(policy.get_site_rp_id(settings))

				settings = frappe.get_doc("Passkey Settings")
				settings.update(
					{
						"passkey_rp_id": "",
						"passkey_origins": "https://erp.example.com",
						"login_with_passkey": 1,
					}
				)
				settings.save(ignore_permissions=True)
				self.assertEqual(policy.get_site_rp_id(settings), "erp.example.com")
				self.assertEqual(
					policy.resolve_expected_origins(settings, "erp.example.com"), ["https://erp.example.com"]
				)

	def test_blank_rp_uses_exact_configured_host(self):
		with patch.dict(frappe.conf, {"host_name": "https://erp.example.com"}):
			self.assertEqual(policy.get_site_rp_id({}), "erp.example.com")
			self.assertTrue(policy.is_stale("example.com", policy.get_site_rp_id({})))

	def test_host_name_with_one_trailing_slash_is_the_site_origin(self):
		for host_name, expected in (
			("https://erp.example.com/", "https://erp.example.com"),
			("erp.example.com/", "https://erp.example.com"),
			("https://erp.example.com:8443/", "https://erp.example.com:8443"),
			("https://erp.example.com/x", None),
			("https://erp.example.com/x/", None),
			("https://erp.example.com//", None),
			("https://erp.example.com/?next=/", None),
			("https://erp.example.com#/", None),
		):
			with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
				self.assertEqual(policy.configured_site_origin(), expected)

	def test_a_space_before_host_names_slash_keeps_the_site_origin_at_save_and_sign_in(self):
		"""A 15.0.10 or 16.0.10 site with RP ID example.com, no Passkey Origins and this host_name kept
		passkeys on; save and sign-in both still trust https://example.com."""
		settings = frappe._dict(passkey_rp_id="example.com", passkey_origins="")
		for host_name in ("example.com /", "https://example.com\u00a0/"):
			with self.subTest(host_name=host_name), patch.dict(frappe.conf, {"host_name": host_name}):
				policy.validate_origins(settings, "example.com")
				self.assertEqual(
					policy.resolve_expected_origins(settings, "example.com"), ["https://example.com"]
				)
				self.assertEqual(policy.get_site_rp_id(settings), "example.com")

	def test_enabling_trusts_a_host_name_with_a_trailing_slash(self):
		"""No Passkey Origins: the site's own origin comes from host_name alone."""
		enabled = frappe.db.get_single_value("Passkey Settings", "login_with_passkey")
		self.addCleanup(flush_settings_cache)
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", "login_with_passkey", enabled or 0)
		with patch.dict(frappe.conf, {"host_name": "https://erp.example.com/"}):
			settings = frappe.get_doc("Passkey Settings")
			settings.update({"passkey_rp_id": "", "passkey_origins": "", "login_with_passkey": 1})
			settings.save(ignore_permissions=True)
			self.assertEqual(policy.resolve_origins(settings, "erp.example.com"), ["https://erp.example.com"])

	def test_http_site_is_operational_without_developer_mode(self):
		settings = {"login_with_passkey": 1}
		with patch.dict(frappe.conf, {"host_name": "http://test_site:8000", "developer_mode": 0}):
			self.assertEqual(policy.get_site_rp_id(settings), "test_site")
			self.assertFalse(policy.is_stale("test_site", policy.get_site_rp_id(settings)))
			self.assertEqual(policy.valid_web_origins(settings, "test_site"), ["http://test_site:8000"])
			problem = policy.get_rp_scope_problem(settings)
			self.assertEqual((problem["status"], problem["reason"]), ("web_works", None))
			self.assertEqual(problem["working_origins"], ["http://test_site:8000"])
			with self.assertRaises(frappe.ValidationError):
				policy.validate_origins(settings, "test_site")

	def test_stale_is_independent_of_enabled(self):
		for credential, site, expected in (
			(" Example.COM ", "example.com", False),
			("", "example.com", True),
			(None, "example.com", True),
			("erp.example.com", "example.com", True),
			("example.com", None, True),
		):
			with self.subTest(credential=credential, site=site):
				self.assertEqual(policy.is_stale(credential, site), expected)
		user = make_user()
		make_credential(user, enabled=0)
		make_credential(user, rp_id="old.example.com")
		self.assertFalse(ceremony.has_usable_credential(user))
		current = make_credential(user)
		self.assertEqual(ceremony.count_usable_credentials(user), 1)
		self.assertEqual(
			[row.name for row in ceremony.usable_credentials(user, fields=("name",))], [current.name]
		)

	def test_diagnostics_distinguish_web_app_and_off(self):
		settings = frappe._dict(login_with_passkey=1, passkey_rp_id="example.com")
		with patch.dict(frappe.conf, {"host_name": "https://outside.test", "developer_mode": 0}):
			problem = policy.get_rp_scope_problem(settings)
			self.assertEqual((problem["status"], problem["reason"]), ("off", "host_outside_rp"))
			settings.passkey_app_origins = "android:apk-key-hash:" + "a" * 43
			problem = policy.get_rp_scope_problem(settings)
			self.assertEqual(problem["status"], "app_only")
			self.assertEqual(problem["working_origins"], [settings.passkey_app_origins])
			settings.passkey_origins = "https://example.com"
			self.assertEqual(policy.get_rp_scope_problem(settings)["status"], "web_works")
		with patch.dict(frappe.conf, {"host_name": "https://example.com/path", "developer_mode": 0}):
			problem = policy.get_rp_scope_problem({"login_with_passkey": 1, "passkey_rp_id": "example.com"})
			self.assertEqual((problem["status"], problem["reason"]), ("off", "no_valid_origins"))
		with patch.dict(frappe.conf, {"host_name": ""}):
			self.assertEqual(policy.get_rp_scope_problem({"login_with_passkey": 1})["reason"], "no_rp_id")
		with patch.dict(frappe.conf, {"host_name": "https://example.com"}):
			problem = policy.get_rp_scope_problem({"login_with_passkey": 1, "passkey_rp_id": "10.0.0.5"})
			self.assertEqual((problem["status"], problem["reason"]), ("off", "invalid_rp_id"))
		self.assertIsNone(policy.get_rp_scope_problem({}))

	def test_insert_normalizes_and_rp_is_write_once(self):
		doc = make_credential(make_user(), rp_id=" Example.COM ")
		self.assertEqual(doc.rp_id, "example.com")
		doc.rp_id = "other.example.com"
		with self.assertRaises(frappe.ValidationError):
			doc.save(ignore_permissions=True)
		self.assertEqual(frappe.db.get_value(doc.doctype, doc.name, "rp_id"), "example.com")

	def test_effect_check_ignores_cached_settings_and_refuses_legacy(self):
		ceremony.require_current_rp({"rp_id": "example.com"}, error=CeremonyExpired)
		frappe.get_cached_doc("Passkey Settings")
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")
		for record in ({}, {"rp_id": None}, {"rp_id": "example.com"}):
			with self.subTest(record=record), self.assertRaises(CeremonyExpired):
				ceremony.require_current_rp(record, error=CeremonyExpired)
