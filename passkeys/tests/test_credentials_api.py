# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Credential-management endpoints on the live bench: ownership /
uniform-not-found (no cross-user IDOR), sudo-gated
delete, the last-credential guard for passkey-only users, rename validation,
and the passkey-grant-only ``set_passkey_only_login`` gate."""

import hashlib
import json
from unittest.mock import patch

import frappe

from passkeys import session, state
from passkeys.api import credentials
from passkeys.errors import ImpersonatedSessionRefused, PasskeyConfirmationRequired
from passkeys.tests.compat import IntegrationTestCase, PinnedSiteRp, arrange_mode_floor, present_grant
from passkeys.tests.factories import make_credential, make_handle, make_user, sign_in


class CredentialManagementTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		arrange_mode_floor(self)  # floor for flagged handles + set_passkey_only_login enables
		self.addCleanup(frappe.set_user, "Administrator")

	@property
	def sid(self) -> str:
		# sign_in() mints a fresh sid; read it live.
		return frappe.session.sid

	def _user(self) -> str:
		return make_user(self)

	def _seed_sudo(self, user, seeded_by="password"):
		state.set_sudo_window(self.sid, {"v": 1, "user": user, "seeded_by": seeded_by}, ttl=600)

	def _seed_grant(self, user, action, params, method="passkey"):
		token = frappe.generate_hash()
		state.store_grant(
			hashlib.sha256(token.encode()).hexdigest(),
			{
				"v": 1,
				"user": user,
				"sid_hash": state.sid_hash(self.sid),
				"action": action,
				"method": method,
				"payload_hash": session.payload_hash(params),
			},
		)
		present_grant(token)

	# ---- list + ownership ------------------------------------

	def test_list_returns_only_own_credentials(self):
		user_a, user_b = self._user(), self._user()
		cred_a = make_credential(user_a, label="A key")
		cred_b = make_credential(user_b, label="B key")
		sign_in(user_a)
		names = [row["name"] for row in credentials.list_credentials()["credentials"]]
		self.assertIn(cred_a.name, names)
		self.assertNotIn(cred_b.name, names)

	def test_list_says_whether_passkey_only_sign_in_covers_the_caller(self):
		"""The switch's help says what it does: the sign-in veto skips Administrator."""
		sign_in(self._user())
		self.assertIs(credentials.list_credentials()["passkey_only_applies"], True)
		sign_in("Administrator")
		self.assertIs(credentials.list_credentials()["passkey_only_applies"], False)

	def test_list_reports_rp_staleness_separately_from_enabled(self):
		user = self._user()
		cases = [
			("Example.COM", 1, False, True),
			("example.com", 0, False, False),
			("old.example.com", 1, True, False),
			("old.example.com", 0, True, False),
			("", 1, True, False),
		]
		rows = [
			(make_credential(user, rp_id=rp, enabled=enabled), stale, usable)
			for rp, enabled, stale, usable in cases
		]
		sign_in(user)
		result = credentials.list_credentials()
		self.assertEqual(result["site_rp_id"], "example.com")
		by_name = {row["name"]: row for row in result["credentials"]}
		for doc, stale, usable in rows:
			with self.subTest(name=doc.name):
				self.assertEqual(by_name[doc.name]["rp_id"] or "", doc.rp_id or "")
				self.assertIs(by_name[doc.name]["stale"], stale)
				self.assertIs(by_name[doc.name]["usable"], usable)

	def test_list_off_marks_every_row_stale_and_unusable(self):
		from passkeys.tests.compat import flush_settings_cache

		original_apps = frappe.db.get_single_value("Passkey Settings", "passkey_app_origins")
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", "passkey_app_origins", original_apps)
		user = self._user()
		make_credential(user)
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "outside.test")
		frappe.db.set_single_value("Passkey Settings", "passkey_app_origins", "")
		flush_settings_cache()
		sign_in(user)
		with patch.dict(frappe.conf, {"host_name": "https://example.com"}):
			result = credentials.list_credentials()
		self.assertIsNone(result["site_rp_id"])
		self.assertIs(result["credentials"][0]["stale"], True)
		self.assertIs(result["credentials"][0]["usable"], False)

	def test_owner_can_still_remove_a_flagged_stale_credential(self):
		user = self._user()
		row = make_credential(user, rp_id="other.example", flagged=1)
		sign_in(user)
		self._seed_sudo(user)
		self.assertEqual(credentials.delete_credential(row.name), {"deleted": row.name})
		self.assertFalse(frappe.db.exists("WebAuthn Credential", row.name))

	def test_list_carries_server_resolved_provider(self):
		"""Each row ships a `provider` key resolved from the vendored
		AAGUID snapshot — a mapped AAGUID names its provider; an unmapped or
		absent AAGUID ships None (the client's cue for "Unknown provider")."""
		user = self._user()
		known = make_credential(user, label="mapped", aaguid="ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")
		unknown = make_credential(user, label="unmapped", aaguid="11111111-2222-3333-4444-555555555555")
		bare = make_credential(user, label="no aaguid")
		sign_in(user)
		by_name = {row["name"]: row for row in credentials.list_credentials()["credentials"]}
		self.assertEqual(by_name[known.name]["provider"], "Google Password Manager")
		self.assertIsNone(by_name[unknown.name]["provider"])
		self.assertIsNone(by_name[bare.name]["provider"])

	# ---- rename (display-only, no sudo) ----------------------------

	def test_rename_happy_path(self):
		user = self._user()
		cred = make_credential(user, label="Old")
		sign_in(user)
		result = credentials.rename_credential(cred.name, "My Laptop")
		self.assertEqual(result["label"], "My Laptop")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", cred.name, "label"), "My Laptop")

	def test_rename_rejects_empty_label(self):
		user = self._user()
		cred = make_credential(user)
		sign_in(user)
		with self.assertRaises(frappe.ValidationError):
			credentials.rename_credential(cred.name, "   ")

	def test_rename_rejects_non_string_label(self):
		user = self._user()
		cred = make_credential(user, label="Original")
		sign_in(user)
		with self.assertRaises(frappe.exceptions.FrappeTypeError):
			credentials.rename_credential(cred.name, {"name": "Laptop"})
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", cred.name, "label"), "Original")

	def test_rename_sanitizes_label(self):
		user = self._user()
		cred = make_credential(user)
		sign_in(user)
		credentials.rename_credential(cred.name, "<b>Phone</b>")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", cred.name, "label"), "Phone")
		# a tag left open has no ">" for strip_html to find; no "<" or ">" is kept
		credentials.rename_credential(cred.name, "Phone <img src=x onerror=alert(1)//")
		self.assertEqual(
			frappe.db.get_value("WebAuthn Credential", cred.name, "label"),
			"Phone img src=x onerror=alert(1)//",
		)

	def test_rename_caps_label(self):
		user = self._user()
		cred = make_credential(user)
		sign_in(user)
		credentials.rename_credential(cred.name, "x" * 200)
		self.assertEqual(len(frappe.db.get_value("WebAuthn Credential", cred.name, "label")), 140)

	def test_rename_rejects_empty_after_sanitize(self):
		user = self._user()
		cred = make_credential(user)
		sign_in(user)
		with self.assertRaises(frappe.ValidationError):
			credentials.rename_credential(cred.name, "<b></b>")

	def test_rename_does_not_clobber_concurrent_auth_state(self):
		user = self._user()
		cred = make_credential(user, label="Old", sign_count=1)
		sign_in(user)
		real_own_credential = credentials._own_credential

		def load_then_authenticate(owner, name):
			doc = real_own_credential(owner, name)
			frappe.db.set_value(
				"WebAuthn Credential",
				name,
				{"flagged": 1, "sign_count": 9},
				update_modified=False,
			)
			return doc

		with patch("passkeys.api.credentials._own_credential", side_effect=load_then_authenticate):
			credentials.rename_credential(cred.name, "Renamed")

		values = frappe.db.get_value(
			"WebAuthn Credential", cred.name, ["label", "flagged", "sign_count"], as_dict=True
		)
		self.assertEqual((values.label, values.flagged, values.sign_count), ("Renamed", 1, 9))

	def test_rename_is_recorded_in_the_passkey_history(self):
		user = self._user()
		cred = make_credential(user, label="Old")
		sign_in(user)
		credentials.rename_credential(cred.name, "Work laptop")
		versions = frappe.get_all(
			"Version",
			filters={"ref_doctype": "WebAuthn Credential", "docname": cred.name},
			fields=["data", "owner"],
		)
		self.assertEqual([version.owner for version in versions], [user])
		self.assertIn(["label", "Old", "Work laptop"], json.loads(versions[0].data)["changed"])

	def test_rename_cross_user_is_uniform_not_found(self):
		user_a, user_b = self._user(), self._user()
		cred_b = make_credential(user_b)
		sign_in(user_a)
		with self.assertRaises(frappe.DoesNotExistError):
			credentials.rename_credential(cred_b.name, "hijack")

	def test_rename_missing_name_is_uniform_not_found(self):
		user = self._user()
		sign_in(user)
		with self.assertRaises(frappe.DoesNotExistError):
			credentials.rename_credential("nonexistent-credential", "x")

	# ---- delete: sudo gate + ownership + last-credential guard -------------

	def test_delete_requires_sudo_window(self):
		user = self._user()
		make_credential(user)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		with self.assertRaises(PasskeyConfirmationRequired):
			credentials.delete_credential(make_credential(user).name)

	def test_delete_happy_path_with_sudo(self):
		user = self._user()
		keep = make_credential(user, label="keep")
		drop = make_credential(user, label="drop")
		sign_in(user)
		self._seed_sudo(user)
		credentials.delete_credential(drop.name)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", drop.name))
		self.assertTrue(frappe.db.exists("WebAuthn Credential", keep.name))

	def test_delete_cross_user_is_uniform_not_found(self):
		user_a, user_b = self._user(), self._user()
		cred_b = make_credential(user_b)
		sign_in(user_a)
		self._seed_sudo(user_a)
		with self.assertRaises(frappe.DoesNotExistError):
			credentials.delete_credential(cred_b.name)
		# untouched — a foreign delete never mutated B's row
		self.assertTrue(frappe.db.exists("WebAuthn Credential", cred_b.name))

	def test_delete_last_credential_of_passkey_only_user_refused(self):
		user = self._user()
		only = make_credential(user)
		make_handle(user, passkey_only_login=1)  # handle floor allows: 1 enabled credential
		sign_in(user)
		self._seed_sudo(user)
		with self.assertRaises(frappe.ValidationError):
			credentials.delete_credential(only.name)
		self.assertTrue(frappe.db.exists("WebAuthn Credential", only.name))

	def test_last_credential_refusal_names_the_active_setting(self):
		user = self._user()
		only = make_credential(user)
		handle = make_handle(user)
		sign_in(user)
		self._seed_sudo(user)
		for passkey_only, site_disabled in ((1, 0), (0, 1), (1, 1)):
			frappe.db.set_value("WebAuthn User Handle", handle.name, "passkey_only_login", passkey_only)
			with patch("frappe.get_system_settings", return_value=site_disabled):
				for path in ("api", "delete", "disable"):
					with self.subTest(passkey_only=passkey_only, site_disabled=site_disabled, path=path):
						with self.assertRaises(frappe.ValidationError) as raised:
							if path == "api":
								credentials.delete_credential(only.name)
							else:
								only._guard_last_login_method(path)
						message = str(raised.exception)
						if passkey_only:
							self.assertIn("passkey-only sign-in is on", message)
							if path != "api":  # an admin's form: where to turn it off
								self.assertIn("on their User record (Passkeys section)", message)
						else:
							self.assertIn("Disable Username/Password Login", message)
							self.assertIn("System Settings", message)
							self.assertIn(
								"another enabled passkey or turn off Disable Username/Password Login", message
							)
							self.assertNotIn("another login method", message)
							self.assertNotIn("passkey-only sign-in", message.lower())
		self.assertTrue(frappe.db.exists("WebAuthn Credential", only.name))

	def test_delete_non_last_credential_of_passkey_only_user_allowed(self):
		user = self._user()
		make_credential(user, label="one")
		two = make_credential(user, label="two")
		make_handle(user, passkey_only_login=1)
		sign_in(user)
		self._seed_sudo(user)
		credentials.delete_credential(two.name)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", two.name))

	# ---- set_passkey_only_login — passkey grant only ----------

	def test_set_passkey_only_refused_without_grant(self):
		user = self._user()
		make_credential(user)
		make_credential(user)
		sign_in(user)
		with self.assertRaisesRegex(PasskeyConfirmationRequired, "Confirm it's you to manage passkeys."):
			credentials.set_passkey_only_login(1)
		# passkey-grade only — no password / sudo fallback is offered
		self.assertEqual(frappe.local.response.get("methods"), ["passkey"])

	def test_set_passkey_only_refused_with_only_a_sudo_window(self):
		user = self._user()
		make_credential(user)
		make_credential(user)
		sign_in(user)
		# a password-seeded sudo window must NOT satisfy the flag toggle
		self._seed_sudo(user, seeded_by="password")
		with self.assertRaisesRegex(PasskeyConfirmationRequired, "Confirm it's you to manage passkeys."):
			credentials.set_passkey_only_login(1)

	def test_set_passkey_only_enable_requires_two_passkeys(self):
		user = self._user()
		make_credential(user)  # only one
		sign_in(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		with self.assertRaises(frappe.ValidationError):
			credentials.set_passkey_only_login(1)

	def test_set_passkey_only_enable_refused_with_zero_enabled_credentials(self):
		"""The reverse-race floor, sequential form: with no enabled credential at
		all (a disabled shell does not count) the enable direction refuses and
		the flag stays off."""
		user = self._user()
		make_credential(user, enabled=0)
		make_handle(user)
		sign_in(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		with self.assertRaises(frappe.ValidationError):
			credentials.set_passkey_only_login(1)
		self.assertFalse(frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login"))

	def test_set_passkey_only_enable_with_grant_and_two_passkeys(self):
		user = self._user()
		make_credential(user)
		make_credential(user)
		make_handle(user)  # registration mints the handle; the flag lives on it
		sign_in(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		result = credentials.set_passkey_only_login(1)
		self.assertEqual(result["passkey_only_login"], 1)

	def test_set_passkey_only_disable_with_grant(self):
		user = self._user()
		make_credential(user)
		make_handle(user, passkey_only_login=1)
		sign_in(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": False})
		result = credentials.set_passkey_only_login(0)
		self.assertEqual(result["passkey_only_login"], 0)

	def test_set_passkey_only_end_to_end_grant_matches_the_401_fingerprint(self):
		"""C2 (E2E): the 401 the toggle raises must carry the SAME payload fingerprint
		the retry's consume recomputes — a passkey grant minted from that fingerprint
		verbatim (exactly what begin_confirmation's echo + verify_confirmation produce)
		must then satisfy the retry. The bug shipped a None fingerprint, so the grant
		could never match and the toggle could NEVER succeed end to end. Both directions."""
		for enabled, want in ((1, 1), (0, 0)):
			user = self._user()
			make_credential(user)
			make_credential(user)  # ≥2 enabled (the enable-direction floor)
			make_handle(user, passkey_only_login=(0 if enabled else 1))
			sign_in(user)
			frappe.local.form_dict = frappe._dict()
			frappe.local.response = frappe._dict()

			# 1) no grant → 401 carrying the SERVER-computed fingerprint of THIS payload
			with self.assertRaises(PasskeyConfirmationRequired):
				credentials.set_passkey_only_login(enabled)
			fingerprint = frappe.local.response.get("payload_fingerprint")
			self.assertEqual(fingerprint, session.payload_hash({"enabled": bool(enabled)}))

			# 2) mint a passkey grant bound to that fingerprint verbatim
			token = frappe.generate_hash()
			state.store_grant(
				hashlib.sha256(token.encode()).hexdigest(),
				{
					"v": 1,
					"user": user,
					"sid_hash": state.sid_hash(self.sid),
					"action": session.SET_PASSKEY_ONLY_ACTION,
					"method": "passkey",
					"payload_hash": fingerprint,
				},
			)
			present_grant(token)

			# 3) retry with the grant → the toggle persists
			result = credentials.set_passkey_only_login(enabled)
			self.assertEqual(result["passkey_only_login"], want)

	def test_passkey_only_switch_reads_form_encoded_booleans(self):
		"""A form-encoded "true" asks for "On" (cint read it as off); a non-boolean is refused
		before the grant is spent."""
		user = self._user()
		make_credential(user)
		make_credential(user)
		make_handle(user)
		sign_in(user)
		frappe.local.form_dict = frappe._dict()
		frappe.local.response = frappe._dict()
		with self.assertRaises(PasskeyConfirmationRequired):
			credentials.set_passkey_only_login("true")
		self.assertEqual(
			frappe.local.response["payload_fingerprint"], session.payload_hash({"enabled": True})
		)
		self.assertEqual(frappe.local.response["parameter_summary"][0]["value"], "On")

		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		with self.assertRaisesRegex(frappe.ValidationError, "Passkey-only sign-in must be true or false."):
			credentials.set_passkey_only_login("maybe")
		self.assertEqual(credentials.set_passkey_only_login("true")["passkey_only_login"], 1)

	def test_set_passkey_only_rate_limit_raises_429(self):
		user = self._user()
		sign_in(user)
		frappe.local.form_dict = frappe._dict()
		counter = f"{state.RATE_LIMIT_PREFIX}set_passkey_only_login:{user}"
		self.addCleanup(state.clear_counter, counter)

		for _ in range(20):
			with self.assertRaises(PasskeyConfirmationRequired):
				credentials.set_passkey_only_login(1)
		with self.assertRaises(frappe.TooManyRequestsError) as ctx:
			credentials.set_passkey_only_login(1)
		self.assertEqual(ctx.exception.http_status_code, 429)

	def test_list_credentials_carries_passkey_only_login_flag(self):
		"""C2-payload-exposure: the client reads passkey_only_login from the list
		payload — it must be present and reflect a flip."""
		user = self._user()
		make_credential(user)
		make_handle(user, passkey_only_login=0)
		sign_in(user)
		self.assertEqual(credentials.list_credentials()["passkey_only_login"], 0)
		frappe.db.set_value("WebAuthn User Handle", {"user": user}, "passkey_only_login", 1)
		self.assertEqual(credentials.list_credentials()["passkey_only_login"], 1)

	def test_authed_rate_limit_is_per_user(self):
		"""An authed endpoint driven past its per-user limit 429s; a
		different user is unaffected (the limit keys on frappe.session.user)."""
		user_a, user_b = self._user(), self._user()
		make_credential(user_a)
		make_credential(user_b)
		sign_in(user_a)
		for _ in range(60):  # list_credentials is 60/min/user
			credentials.list_credentials()
		with self.assertRaises(frappe.TooManyRequestsError):
			credentials.list_credentials()
		# a different user has their own counter — unaffected
		sign_in(user_b)
		self.assertIn("credentials", credentials.list_credentials())

	# ---- impersonated session: read-only -----------------------------------

	def test_impersonated_session_cannot_rename_delete_or_toggle_passkey_only(self):
		# Every other gate is open (a full sudo window, a matching passkey grant, two
		# passkeys), so only the impersonation guard refuses, before any rate limit.
		user = self._user()
		laptop = make_credential(user, label="Laptop")
		make_credential(user, label="Phone")
		make_handle(user)
		sign_in(user)
		self._seed_sudo(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		calls = {
			"rename_credential": lambda: credentials.rename_credential(laptop.name, "Renamed"),
			"set_passkey_only_login": lambda: credentials.set_passkey_only_login(1),
			"delete_credential": lambda: credentials.delete_credential(laptop.name),
		}
		for endpoint, call in calls.items():
			counter = f"{state.RATE_LIMIT_PREFIX}{endpoint}:{user}"
			self.addCleanup(state.clear_counter, counter)
			with self.subTest(endpoint=endpoint):
				with self.assertRaises(ImpersonatedSessionRefused):
					call()
				self.assertEqual(state.get_counter(counter), 0)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", laptop.name, "label"), "Laptop")
		self.assertEqual(frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login"), 0)

		# The same session, no longer impersonated, passes every gate.
		frappe.session.data.pop("impersonated_by")
		for call in calls.values():
			call()
		self.assertEqual(frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login"), 1)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", laptop.name))

	def test_impersonated_session_can_still_list_credentials(self):
		user = self._user()
		cred = make_credential(user)
		sign_in(user)
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		names = [row["name"] for row in credentials.list_credentials()["credentials"]]
		self.assertEqual(names, [cred.name])

	def test_stale_delete_and_disable_do_not_protect_unusable_rows(self):
		from passkeys.tests.compat import bust_system_settings_cache

		for site_disabled in (False, True):
			for action in ("delete", "disable"):
				with self.subTest(site_disabled=site_disabled, action=action):
					user = self._user()
					cred = make_credential(user)
					make_handle(user, passkey_only_login=int(not site_disabled))
					frappe.db.set_value(cred.doctype, cred.name, "rp_id", "old.example.com")
					original = frappe.db.get_single_value("System Settings", "disable_user_pass_login")
					try:
						frappe.db.set_single_value(
							"System Settings", "disable_user_pass_login", int(site_disabled)
						)
						bust_system_settings_cache()
						sign_in(user)
						self._seed_sudo(user)
						if action == "delete":
							credentials.delete_credential(cred.name)
							self.assertFalse(frappe.db.exists(cred.doctype, cred.name))
						else:
							cred.reload()
							cred.enabled = 0
							cred.save(ignore_permissions=True)
							self.assertEqual(frappe.db.get_value(cred.doctype, cred.name, "enabled"), 0)
					finally:
						frappe.db.set_single_value("System Settings", "disable_user_pass_login", original)
						bust_system_settings_cache()
						frappe.set_user("Administrator")

	def test_stale_rows_do_not_satisfy_two_passkey_enable_floor(self):
		user = self._user()
		make_credential(user)
		make_credential(user, rp_id="old.example.com")
		sign_in(user)
		self._seed_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		with self.assertRaises(frappe.ValidationError):
			credentials.set_passkey_only_login(True)

	def test_last_usable_credential_stays_protected_with_stale_survivor(self):
		from passkeys.tests.compat import bust_system_settings_cache

		for site_disabled in (False, True):
			user = self._user()
			current = make_credential(user)
			make_credential(user, rp_id="old.example.com")
			make_handle(user, passkey_only_login=int(not site_disabled))
			original = frappe.db.get_single_value("System Settings", "disable_user_pass_login")
			try:
				frappe.db.set_single_value("System Settings", "disable_user_pass_login", int(site_disabled))
				bust_system_settings_cache()
				sign_in(user)
				self._seed_sudo(user)
				with self.assertRaises(frappe.ValidationError):
					credentials.delete_credential(current.name)
				current.reload()
				current.enabled = 0
				with self.assertRaises(frappe.ValidationError):
					current.save(ignore_permissions=True)
				self.assertEqual(frappe.db.get_value(current.doctype, current.name, "enabled"), 1)
			finally:
				frappe.db.set_single_value("System Settings", "disable_user_pass_login", original)
				bust_system_settings_cache()
				frappe.set_user("Administrator")


class AdminInterlockTest(PinnedSiteRp, IntegrationTestCase):
	"""Lockout interlock: a System Manager cannot disable/delete the last
	enabled credential of a passkey-only user; owner notice is still sent; the
	User-delete cascade is never blocked by it."""

	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.set_user, "Administrator")
		arrange_mode_floor(self)  # mode floor for the flagged handles this interlock battery creates
		self.sent = []
		self._orig_sendmail = frappe.sendmail
		frappe.sendmail = lambda **kw: self.sent.append(kw)
		self.addCleanup(setattr, frappe, "sendmail", self._orig_sendmail)

	def _user(self) -> str:
		return make_user(self)

	def test_admin_delete_last_credential_of_passkey_only_user_blocked(self):
		user = self._user()
		cred = make_credential(user)
		make_handle(user, passkey_only_login=1)
		sign_in("Administrator")
		with self.assertRaises(frappe.ValidationError):
			frappe.delete_doc("WebAuthn Credential", cred.name, ignore_permissions=True)
		self.assertTrue(frappe.db.exists("WebAuthn Credential", cred.name))

	def test_admin_disable_last_credential_of_passkey_only_user_blocked(self):
		user = self._user()
		cred = make_credential(user)
		make_handle(user, passkey_only_login=1)
		doc = frappe.get_doc("WebAuthn Credential", cred.name)
		doc.enabled = 0
		with self.assertRaises(frappe.ValidationError):
			doc.save(ignore_permissions=True)

	def test_admin_disable_non_last_credential_notifies_owner(self):
		user = self._user()
		make_credential(user)
		drop = make_credential(user)
		make_handle(user, passkey_only_login=1)
		doc = frappe.get_doc("WebAuthn Credential", drop.name)
		doc.enabled = 0
		doc.save(ignore_permissions=True)  # another enabled survives ⇒ allowed
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", drop.name, "enabled"), 0)
		self.assertTrue(any("disabled" in m["subject"].lower() for m in self.sent))

	def test_disabling_a_passkey_on_its_form_says_it_is_disabled(self):
		user = self._user()
		make_credential(user)
		doc = frappe.get_doc("WebAuthn Credential", make_credential(user, label="Old tablet").name)
		doc.enabled = 0
		frappe.local.message_log = []
		doc.save(ignore_permissions=True)
		alerts = [m for m in frappe.local.message_log if m.get("alert")]
		self.assertEqual(
			[(m.get("message"), m.get("indicator")) for m in alerts],
			[("Old tablet is disabled and can't be used to sign in.", "green")],
		)

	def test_the_credential_and_user_handle_records_are_titled_by_passkey_name_and_user(self):
		self.assertEqual(frappe.get_meta("WebAuthn Credential").title_field, "label")
		self.assertEqual(frappe.get_meta("WebAuthn User Handle").title_field, "user")

	def test_user_delete_cascade_is_not_blocked_by_the_interlock(self):
		user = make_user()
		make_credential(user)
		make_handle(user, passkey_only_login=1)
		# the User on_trash cascade uses raw db.delete — must NOT trip the
		# last-credential interlock, or a passkey-only user could never be deleted.
		frappe.delete_doc("User", user, force=1, ignore_permissions=True)
		self.assertFalse(frappe.db.exists("User", user))
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))
