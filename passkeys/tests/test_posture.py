# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Admin security-posture verdict. ``classify_posture`` is pure (no DB / request), so
the permutation coverage runs on plain input dicts; one smoke test exercises the real
``build_posture`` reads + the whitelisted endpoint shape."""

from unittest.mock import patch

import frappe

from passkeys import posture
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import IntegrationTestCase, PinnedSiteRp

# A fully-locked-down baseline: passwordless first factor on, no other stock login
# method, hardening on. Tests override just the fields they exercise.
_LOCKED = {
	"first_factor": True,
	"second_factor": False,
	"otp_fallback_enabled": False,
	"config_read_failed": False,
	"password_login_enabled": False,
	"email_link_login": False,
	"social_providers": [],
	"ldap_enabled": False,
	"core_2fa_enabled": False,
	"core_2fa_method": None,
	"passkey_only_user_count": 5,
	"login_user_count": 5,
	"enforcement_effective": True,
	"sign_count_hard_fail": True,
	"reauth_window": 600,
	"administrator_has_enabled_passkey": True,
}


def _ctx(**overrides):
	ctx = dict(_LOCKED)
	ctx.update(overrides)
	return ctx


def _codes(result):
	return [row["code"] for row in result["rows"]]


class ClassifyPostureTest(IntegrationTestCase):
	def test_locked_down_site_has_no_bypass(self):
		result = posture.classify_posture(_ctx())
		self.assertFalse(result["verdict"]["can_bypass"])
		self.assertEqual(result["verdict"]["bypass_labels"], [])
		self.assertEqual(result["verdict"]["tone"], "good")
		# only the honest-limit disclaimer survives, and it is not deterministically detectable
		self.assertIn("custom_apps", _codes(result))
		disclaimer = next(r for r in result["rows"] if r["code"] == "custom_apps")
		self.assertFalse(disclaimer["detectable"])

	def test_no_mode_reports_not_active(self):
		result = posture.classify_posture(_ctx(first_factor=False, second_factor=False))
		self.assertFalse(result["verdict"]["can_bypass"])
		self.assertEqual(_codes(result), ["no_mode", "custom_apps"])

	def test_site_off_verdict_and_row_name_the_reason(self):
		"""The off-site verdict (high, before bypass classification) and its row name the real
		reason; no RP ID leaves no blank where the RP ID would go."""
		cases = (
			(
				"host_outside_rp",
				"example.com",
				"Passkeys are off on this site: its address isn't covered by the RP ID.",
				"This site's address isn't covered by the RP ID example.com, so no passkey can sign in here and passkey requirements are paused.",
			),
			(
				"no_valid_origins",
				"example.com",
				"Passkeys are off on this site: none of its origins is inside the RP ID.",
				"None of this site's origins is inside the RP ID example.com, so passkey requirements are paused.",
			),
			(
				"no_rp_id",
				None,
				"Passkeys are off on this site: no RP ID resolves.",
				"No RP ID resolves for this site, so no passkey can sign in here and passkey requirements are paused.",
			),
			(
				"invalid_rp_id",
				None,
				"Passkeys are off on this site: the Passkey RP ID isn't a host name.",
				"The saved Passkey RP ID isn't a host name, so no passkey can sign in here and passkey requirements are paused.",
			),
		)
		for reason, rp_id, headline, why in cases:
			with self.subTest(reason=reason):
				problem = {"status": "off", "reason": reason, "rp_id": rp_id}
				result = posture.classify_posture(_ctx(rp_scope_problem=problem, password_login_enabled=True))
				self.assertEqual(result["verdict"]["tone"], "high")
				self.assertEqual(result["verdict"]["headline"], headline)
				self.assertEqual(_codes(result), ["site_not_covered", "custom_apps"])
				row = result["rows"][0]
				self.assertEqual(row["severity"], "high")
				self.assertEqual(row["why"], why)

	def test_operational_app_or_web_path_does_not_report_site_off(self):
		for status in ("app_only", "web_works"):
			result = posture.classify_posture(_ctx(rp_scope_problem={"status": status}))
			self.assertNotIn("site_not_covered", _codes(result))
			self.assertEqual(result["verdict"]["tone"], "good")

	def test_disabled_modes_take_precedence_over_rp_problem(self):
		result = posture.classify_posture(
			_ctx(first_factor=False, second_factor=False, rp_scope_problem={"status": "off"})
		)
		self.assertEqual(_codes(result), ["no_mode", "custom_apps"])

	def test_password_login_is_a_first_factor_bypass(self):
		result = posture.classify_posture(_ctx(password_login_enabled=True))
		self.assertTrue(result["verdict"]["can_bypass"])
		self.assertIn("password sign-in", result["verdict"]["bypass_labels"])
		row = next(r for r in result["rows"] if r["code"] == "password_login")
		self.assertEqual(row["severity"], "high")
		self.assertTrue(row["detectable"])
		self.assertIn("does not cover Administrator", row["recommendation"])
		# password reset + adoption ride along once password sign-in is a bypass
		self.assertIn("password_reset", _codes(result))
		self.assertIn("adoption", _codes(result))

	def test_password_login_not_a_bypass_in_second_factor_only_mode(self):
		# second-factor-only: password rides the passkey step, so it is NOT a bypass; the
		# floor row (core 2FA) carries the risk instead.
		result = posture.classify_posture(
			_ctx(first_factor=False, second_factor=True, password_login_enabled=True, core_2fa_enabled=True)
		)
		self.assertNotIn("password_login", _codes(result))
		self.assertNotIn("password_reset", _codes(result))
		self.assertIn("core_2fa_on", _codes(result))
		self.assertFalse(result["verdict"]["can_bypass"])

	def test_second_factor_otp_fallback_controls_bypass_verdict(self):
		for enabled, can_bypass in ((True, True), (False, False)):
			with self.subTest(enabled=enabled):
				result = posture.classify_posture(
					_ctx(
						first_factor=False,
						second_factor=True,
						otp_fallback_enabled=enabled,
						password_login_enabled=True,
						core_2fa_enabled=True,
					)
				)
				self.assertEqual(result["verdict"]["can_bypass"], can_bypass)
				self.assertEqual("otp_fallback" in _codes(result), enabled)

	def test_both_modes_do_not_report_password_as_a_bypass(self):
		result = posture.classify_posture(
			_ctx(
				first_factor=True,
				second_factor=True,
				otp_fallback_enabled=True,
				password_login_enabled=True,
				core_2fa_enabled=True,
			)
		)
		self.assertNotIn("password_login", _codes(result))
		self.assertIn("otp_fallback", _codes(result))
		self.assertTrue(result["verdict"]["can_bypass"])

	def test_second_factor_floor_off_is_unsupported_but_final_vetoed(self):
		result = posture.classify_posture(
			_ctx(first_factor=False, second_factor=True, core_2fa_enabled=False)
		)
		self.assertFalse(result["verdict"]["can_bypass"])
		row = next(r for r in result["rows"] if r["code"] == "core_2fa_off")
		self.assertEqual(row["severity"], "high")
		self.assertIsNone(row["bypass_label"])

	def test_social_and_ldap_and_email_link_are_bypasses(self):
		result = posture.classify_posture(
			_ctx(social_providers=["Google", "GitHub"], ldap_enabled=True, email_link_login=True)
		)
		labels = result["verdict"]["bypass_labels"]
		self.assertIn("social login", labels)
		self.assertIn("LDAP sign-in", labels)
		self.assertIn("email-link sign-in", labels)
		social = next(r for r in result["rows"] if r["code"] == "social_login")
		self.assertIn("Google", social["what"])
		self.assertIn("GitHub", social["what"])
		# email-link is a softer bypass than social/ldap
		email = next(r for r in result["rows"] if r["code"] == "email_link")
		self.assertEqual(email["severity"], "medium")

	def test_alternate_logins_are_availability_risks_not_bypasses_under_second_factor(self):
		result = posture.classify_posture(
			_ctx(
				first_factor=False,
				second_factor=True,
				core_2fa_enabled=True,
				social_providers=["Google"],
				ldap_enabled=True,
				email_link_login=True,
			)
		)
		self.assertFalse(result["verdict"]["can_bypass"])
		for code in ("social_login", "ldap", "email_link"):
			row = next(r for r in result["rows"] if r["code"] == code)
			self.assertIsNone(row["bypass_label"])
			self.assertIn("cannot finish", row["why"])

	def test_bypass_labels_are_severity_ordered(self):
		# password(high) + email-link(medium) → high label precedes the medium label.
		result = posture.classify_posture(_ctx(password_login_enabled=True, email_link_login=True))
		labels = result["verdict"]["bypass_labels"]
		self.assertLess(labels.index("password sign-in"), labels.index("email-link sign-in"))

	def test_hardening_rows_only_when_weak(self):
		soft = posture.classify_posture(_ctx(sign_count_hard_fail=False, reauth_window=3600))
		self.assertIn("sign_count_soft", _codes(soft))
		self.assertIn("reauth_window", _codes(soft))
		# defaults (hard-fail on, short window) → neither row
		strong = posture.classify_posture(_ctx(sign_count_hard_fail=True, reauth_window=600))
		self.assertNotIn("sign_count_soft", _codes(strong))
		self.assertNotIn("reauth_window", _codes(strong))

	def test_administrator_password_row_when_second_factor_leaves_admin_on_password(self):
		shown = posture.classify_posture(
			_ctx(
				first_factor=False,
				second_factor=True,
				password_login_enabled=True,
				core_2fa_enabled=True,
				administrator_has_enabled_passkey=False,
			)
		)
		row = next(r for r in shown["rows"] if r["code"] == "administrator_password")
		self.assertEqual(row["severity"], "medium")
		self.assertIn("named System Manager", row["recommendation"])
		self.assertIn("notify_admin_access_to_system_manager", row["recommendation"])
		# the headline must not claim passkeys are the only way in while Administrator is not
		self.assertTrue(shown["verdict"]["can_bypass"])
		self.assertIn(row["bypass_label"], shown["verdict"]["bypass_labels"])

	def test_administrator_password_row_hidden_when_covered_or_password_off(self):
		covered = _ctx(
			first_factor=False,
			second_factor=True,
			password_login_enabled=True,
			core_2fa_enabled=True,
			administrator_has_enabled_passkey=True,
		)
		password_off = _ctx(
			first_factor=False,
			second_factor=True,
			password_login_enabled=False,
			core_2fa_enabled=True,
			administrator_has_enabled_passkey=False,
		)
		second_off = _ctx(password_login_enabled=True, administrator_has_enabled_passkey=False)
		for ctx in (covered, password_off, second_off):
			with self.subTest(ctx=ctx):
				self.assertNotIn("administrator_password", _codes(posture.classify_posture(ctx)))

	def test_every_row_carries_the_full_contract(self):
		result = posture.classify_posture(
			_ctx(password_login_enabled=True, email_link_login=True, sign_count_hard_fail=False)
		)
		for row in result["rows"]:
			for key in ("code", "severity", "what", "why", "recommendation", "detectable"):
				self.assertIn(key, row)
			self.assertIn(row["severity"], posture.SEVERITY_RANK)
			self.assertTrue(row["what"] and row["recommendation"])


class BuildPostureSmokeTest(PinnedSiteRp, IntegrationTestCase):
	"""Exercises the real reads + the whitelisted endpoint shape against the current
	site — asserts structure, not a specific verdict (site config varies)."""

	def test_build_posture_returns_the_contract(self):
		result = posture.build_posture()
		self.assertIn("verdict", result)
		self.assertIn("rows", result)
		self.assertIsInstance(result["rows"], list)
		self.assertIn("can_bypass", result["verdict"])
		# the honest-limit disclaimer is always present
		self.assertTrue(any(r["code"] == "custom_apps" for r in result["rows"]))

	def test_build_posture_reads_operational_rp(self):
		from passkeys.tests.compat import flush_settings_cache

		for field in ("login_with_passkey", "passkey_app_origins"):
			original = frappe.db.get_single_value("Passkey Settings", field)
			self.addCleanup(frappe.db.set_single_value, "Passkey Settings", field, original)
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 1)
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "outside.test")
		frappe.db.set_single_value("Passkey Settings", "passkey_app_origins", "")
		flush_settings_cache()
		with patch.dict(frappe.conf, {"host_name": "https://example.com"}):
			self.assertIn("site_not_covered", _codes(posture.build_posture()))
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "example.com")
		flush_settings_cache()
		self.assertNotIn("site_not_covered", _codes(posture.build_posture()))

	def test_config_read_failure_returns_degraded_verdict(self):
		with patch("passkeys.posture._enabled_social_providers", side_effect=RuntimeError("read failed")):
			result = posture.build_posture()

		self.assertTrue(result["verdict"]["degraded"])
		self.assertNotEqual(result["verdict"]["tone"], "good")
		self.assertIn("posture_degraded", _codes(result))

	def test_endpoint_is_system_manager_gated(self):
		from passkeys.passkeys.doctype.passkey_settings.passkey_settings import get_security_posture

		# Administrator holds System Manager in the test runner — the endpoint returns.
		result = get_security_posture()
		self.assertIn("verdict", result)

		frappe.set_user("Guest")
		# v15's frappe.only_for is a no-op while flags.in_test is set (v16+ dropped
		# that short-circuit); clear it so the real System Manager gate is exercised.
		saved_in_test = getattr(frappe.flags, "in_test", False)
		frappe.flags.in_test = False
		try:
			with self.assertRaises(frappe.PermissionError):
				get_security_posture()
		finally:
			frappe.flags.in_test = saved_in_test
			frappe.set_user("Administrator")


class AdoptionCountsTest(PinnedSiteRp, IntegrationTestCase):
	"""The adoption numerator (passkey_only handles) is counted over the SAME enabled,
	non-Administrator/Guest population as the denominator, so it can never exceed it
	(n <= m). It used to count handles over ALL users, so an Administrator or disabled
	user with a passkey-only handle could push n above m."""

	def _make_user(self, enabled=1) -> str:
		user = frappe.get_doc(
			{
				"doctype": "User",
				"email": f"posture-{frappe.generate_hash(length=8)}@example.com",
				"first_name": "Posture",
				"enabled": enabled,
				"send_welcome_email": 0,
			}
		)
		user.flags.no_welcome_mail = True
		user.insert(ignore_permissions=True)
		self.addCleanup(
			delete_fixture, "User", user.name, force=1, ignore_permissions=True, delete_permanently=True
		)
		return user.name

	def _passkey_only_handle(self, user: str) -> None:
		from passkeys.tests.factories import make_credential

		credential = make_credential(user)
		handle = frappe.get_doc(
			{"doctype": "WebAuthn User Handle", "user": user, "handle": frappe.generate_hash(length=64)}
		).insert(ignore_permissions=True)
		# flip the flag directly — the enabled-credential floor is irrelevant to counting
		frappe.db.set_value("WebAuthn User Handle", handle.name, "passkey_only_login", 1)
		self.addCleanup(
			delete_fixture,
			"WebAuthn User Handle",
			handle.name,
			force=1,
			ignore_permissions=True,
			delete_permanently=True,
		)

		self.addCleanup(frappe.db.delete, "WebAuthn Credential", {"name": credential.name})

	def test_numerator_never_exceeds_the_denominator(self):
		n0, m0 = posture._adoption_counts()
		self.assertLessEqual(n0, m0)

		# an enabled, eligible user with a passkey-only handle lifts BOTH counts by one
		self._passkey_only_handle(self._make_user(enabled=1))
		n1, m1 = posture._adoption_counts()
		self.assertEqual((n1, m1), (n0 + 1, m0 + 1))

		# a DISABLED user with a passkey-only handle lifts NEITHER (excluded from n and m)
		self._passkey_only_handle(self._make_user(enabled=0))
		n2, m2 = posture._adoption_counts()
		self.assertEqual((n2, m2), (n1, m1))
		self.assertLessEqual(n2, m2)

	def test_administrator_passkey_only_handle_is_excluded_from_numerator(self):
		if frappe.db.exists("WebAuthn User Handle", {"user": "Administrator"}):
			self.skipTest("Administrator already has a WebAuthn User Handle on this site")
		n0, m0 = posture._adoption_counts()
		self._passkey_only_handle("Administrator")
		# Administrator is out of both populations, so neither count moves
		self.assertEqual(posture._adoption_counts(), (n0, m0))

	def test_adoption_counts_require_a_current_enabled_credential(self):
		baseline = posture._adoption_counts()[0]
		user = self._make_user()
		self._passkey_only_handle(user)
		self.assertEqual(posture._adoption_counts()[0], baseline + 1)
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "rp_id", "old.example.com")
		self.assertEqual(posture._adoption_counts()[0], baseline)

	def test_administrator_stale_passkey_does_not_hide_password_warning(self):
		from passkeys.tests.committed_state import restore_rows
		from passkeys.tests.factories import make_credential

		filters = {"user": "Administrator"}
		rows = frappe.db.get_values("WebAuthn Credential", filters, "*", as_dict=True)
		self.addCleanup(restore_rows, "WebAuthn Credential", filters, rows)
		frappe.db.delete("WebAuthn Credential", filters)
		make_credential("Administrator", rp_id="old.example.com")
		with patch.object(posture, "classify_posture", side_effect=lambda ctx: ctx):
			self.assertFalse(posture.build_posture()["administrator_has_enabled_passkey"])
