# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Registration ceremony round-trip on the live bench:
begin issues options + caches the challenge; complete verifies + persists a
credential row; the challenge is single-use; duplicate / cross-account
credential ids are refused; registration is sudo-gated."""

from unittest.mock import patch

import frappe
from frappe.utils import set_request

from passkeys import passkey, state
from passkeys.api import registration
from passkeys.errors import (
	CeremonyExpired,
	CeremonyFailed,
	ImpersonatedSessionRefused,
	PasskeyConfirmationRequired,
)
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import (
	REQUEST_HOST_URL_CONF,
	SPOOFED_BASE_URL,
	SPOOFED_HOST,
	SPOOFED_HOST_HEADERS,
	IntegrationTestCase,
	activity_log_count,
	flush_settings_cache,
	is_signed_out_by_frappe,
)
from passkeys.tests.factories import make_credential, make_user, sign_in
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url

RP_ID = "example.com"
ORIGIN = "https://example.com"


class RegistrationCeremonyTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self._snapshot = frappe.db.get_singles_dict("Passkey Settings")
		settings = frappe.get_doc("Passkey Settings")
		settings.passkey_rp_id = RP_ID
		settings.passkey_origins = ORIGIN
		settings.login_with_passkey = 1
		settings.save(ignore_permissions=True)
		flush_settings_cache()
		self.addCleanup(self._restore_settings)
		self.addCleanup(frappe.set_user, "Administrator")

	def _restore_settings(self):
		for field in (
			"login_with_passkey",
			"passkey_as_second_factor",
			"passkey_rp_id",
			"passkey_origins",
			"passkey_allow_first_enrollment_on_external_login",
			"passkey_notify_on_change",
		):
			frappe.db.set_single_value("Passkey Settings", field, self._snapshot.get(field) or 0)
		flush_settings_cache()

	def _user(self) -> str:
		user = make_user()
		self.addCleanup(
			delete_fixture, "User", user, force=1, ignore_permissions=True, delete_permanently=True
		)
		return user

	def _seed_sudo(self, user, seeded_by="password"):
		state.set_sudo_window(frappe.session.sid, {"user": user, "seeded_by": seeded_by}, ttl=600)

	def _register(self, user, seed="primary", seeded_by="password", flow="explicit"):
		sign_in(user)
		self._seed_sudo(user, seeded_by)
		begun = registration.begin_registration(flow=flow)
		auth = SoftAuthenticator(seed=seed)
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, credprops_rk=True
		)
		return begun, credential, auth

	# ---- happy path -------------------------------------------------------

	def test_full_round_trip_persists_credential(self):
		user = self._user()
		begun, credential, _auth = self._register(user)
		self.assertIn("state_id", begun)
		self.assertEqual(begun["options"]["rp"]["id"], RP_ID)

		result = registration.verify_registration(begun["state_id"], credential)
		row = frappe.get_doc("WebAuthn Credential", result["name"])
		self.assertEqual(row.user, user)
		self.assertEqual(row.credential_id, credential["id"])
		self.assertEqual(row.sign_count, 0)
		self.assertEqual(row.uv_initialized, 1)  # ceremony UV bit
		self.assertEqual(row.discoverable, "Yes")  # credProps.rk=true
		self.assertTrue(row.public_key)
		self.assertEqual(result["signal"]["credential_ids"], [credential["id"]])
		# a WebAuthn User Handle was minted lazily
		self.assertTrue(frappe.db.exists("WebAuthn User Handle", {"user": user}))

	def test_challenge_is_single_use(self):
		user = self._user()
		begun, credential, _auth = self._register(user)
		registration.verify_registration(begun["state_id"], credential)
		# the store row is consumed — a replay of the same state fails closed
		with self.assertRaises(CeremonyExpired):
			registration.verify_registration(begun["state_id"], credential)
		# ...while the reusable sudo window still holds (store invariants)
		self.assertIsNotNone(state.get_sudo_window(frappe.session.sid))

	def test_state_minted_for_another_ceremony_registers_nothing(self):
		user = self._user()
		for ceremony_type in ("login", "second_factor", "confirm"):
			with self.subTest(ceremony_type=ceremony_type):
				begun, credential, _auth = self._register(user, seed=f"retyped-{ceremony_type}")
				record = state.consume_ceremony(begun["state_id"])
				state_id = state.store_ceremony({**record, "type": ceremony_type})
				with self.assertRaises(CeremonyExpired):
					registration.verify_registration(state_id, credential)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def test_guest_verify_does_not_burn_authenticated_users_ceremony(self):
		user = self._user()
		begun, credential, _auth = self._register(user, seed="guest-does-not-burn")
		sid = frappe.session.sid

		frappe.set_user("Guest")
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration(begun["state_id"], credential)

		frappe.set_user(user)
		frappe.session.sid = sid  # back in the session that began the ceremony
		result = registration.verify_registration(begun["state_id"], credential)
		self.assertTrue(result["name"])

	def test_unauthenticated_calls_are_refused_before_argument_checks_and_rate_limits(self):
		for endpoint in ("begin_registration", "verify_registration"):
			key = f"{state.RATE_LIMIT_PREFIX}{endpoint}:Guest"
			state.clear_counter(key)
			self.addCleanup(state.clear_counter, key)
		frappe.set_user("Guest")
		with self.assertRaises(frappe.AuthenticationError):
			registration.begin_registration(flow="bogus")
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration("state", {"response": {}})
		for endpoint in ("begin_registration", "verify_registration"):
			self.assertEqual(state.get_counter(f"{state.RATE_LIMIT_PREFIX}{endpoint}:Guest"), 0)

	def test_impersonated_call_does_not_spend_the_users_rate_limit(self):
		user = self._user()
		sign_in(user)
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		for endpoint in ("begin_registration", "verify_registration"):
			self.addCleanup(state.clear_counter, f"{state.RATE_LIMIT_PREFIX}{endpoint}:{user}")
		with self.assertRaises(ImpersonatedSessionRefused):
			registration.begin_registration(flow="explicit")
		with self.assertRaises(ImpersonatedSessionRefused):
			registration.verify_registration("state", {"response": {}})
		for endpoint in ("begin_registration", "verify_registration"):
			self.assertEqual(state.get_counter(f"{state.RATE_LIMIT_PREFIX}{endpoint}:{user}"), 0)

	def test_malformed_credential_envelope_is_rejected_before_consume(self):
		user = self._user()
		begun, good, _auth = self._register(user, seed="malformed-envelope")
		cases = (
			("non-dict response", {"response": 1}),
			("null client data", {"response": {"clientDataJSON": b64url(b"null")}}),
			("list client data", {"response": {"clientDataJSON": b64url(b"[]")}}),
			("scalar client data", {"response": {"clientDataJSON": b64url(b"1")}}),
		)
		for label, malformed in cases:
			with self.subTest(label=label):
				with self.assertRaises(CeremonyFailed) as ctx:
					registration.verify_registration(begun["state_id"], malformed)
				self.assertEqual(str(ctx.exception), "Passkey registration could not be verified.")

		result = registration.verify_registration(begun["state_id"], good)
		self.assertTrue(result["name"])

	def test_non_string_label_is_rejected_before_consume(self):
		user = self._user()
		begun, credential, _auth = self._register(user, seed="non-string-label")
		with self.assertRaises(frappe.exceptions.FrappeTypeError):
			registration.verify_registration(begun["state_id"], credential, label={"name": "Laptop"})

		result = registration.verify_registration(begun["state_id"], credential, label="Laptop")
		self.assertEqual(result["label"], "Laptop")

	def test_registration_signal_excludes_disabled_credentials(self):
		user = self._user()
		disabled = make_credential(user, enabled=0)
		begun, credential, _auth = self._register(user, seed="signal-enabled-only")

		result = registration.verify_registration(begun["state_id"], credential)

		self.assertNotIn(disabled.credential_id, result["signal"]["credential_ids"])
		self.assertEqual(result["signal"]["credential_ids"], [credential["id"]])

	def test_registration_and_get_signal_data_send_the_same_signal(self):
		user = self._user()
		make_credential(user)
		begun, credential, _auth = self._register(user, seed="signal-parity")

		result = registration.verify_registration(begun["state_id"], credential)

		self.assertEqual(len(result["signal"]["credential_ids"]), 2)
		self.assertEqual(passkey.get_signal_data(), result["signal"])

	def test_duplicate_credential_id_rejected(self):
		user = self._user()
		begun, credential, _auth = self._register(user)
		registration.verify_registration(begun["state_id"], credential)
		# a second ceremony, same authenticator (same credential id) → refused
		begun2, credential2, _ = self._register(user, seed="primary")
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration(begun2["state_id"], credential2)

	def test_refused_registration_keeps_the_user_signed_in(self):
		user = self._user()
		begun, credential, _auth = self._register(user, seed="keeps-session")
		registration.verify_registration(begun["state_id"], credential)

		begun, credential, _auth = self._register(user, seed="keeps-session")
		with self.assertRaises(CeremonyFailed) as duplicate:
			registration.verify_registration(begun["state_id"], credential)
		self.assertEqual(str(duplicate.exception), "This passkey is already registered.")
		self.assertFalse(is_signed_out_by_frappe(duplicate.exception))

		# the shared ceremony helpers refuse with the same class for a signed-in caller
		begun, credential, _auth = self._register(user, seed="keeps-session-retry")
		with self.assertRaises(CeremonyFailed) as malformed:
			registration.verify_registration(begun["state_id"], {"response": 1})
		self.assertFalse(is_signed_out_by_frappe(malformed.exception))

		self.assertTrue(registration.verify_registration(begun["state_id"], credential)["name"])

	def test_registration_engine_failures_answer_ceremony_failed(self):
		"""Every engine rejection answers the documented CeremonyFailed, not its own class
		name as exc_type, and keeps the caller signed in."""
		from passkeys import engine

		user = self._user()
		for failure_class in (
			engine.RegistrationVerificationFailed,
			engine.BackupFlagViolation,
			engine.CredentialTooLong,
			engine.UnsupportedAlgorithm,
			engine.InvalidClientData,
		):
			with self.subTest(failure_class=failure_class.__name__):
				begun, credential, _auth = self._register(user, seed=f"engine-{failure_class.__name__}")
				with (
					patch("passkeys.engine.verify_registration", side_effect=failure_class("cause")),
					self.assertRaises(CeremonyFailed) as rejected,
				):
					registration.verify_registration(begun["state_id"], credential)
				self.assertIs(type(rejected.exception), CeremonyFailed)
				self.assertIsInstance(rejected.exception.__cause__, failure_class)
				self.assertFalse(is_signed_out_by_frappe(rejected.exception))
				self.assertEqual(frappe.session.user, user)

	def test_spoofed_host_headers_never_widen_the_accepted_origins_or_rp_id(self):
		"""RP ID and origins come from pinned settings only, never from the request: a
		passkey created on a sibling subdomain, or for another RP ID, is not saved even when
		Host and X-Forwarded-Host name it."""
		self.addCleanup(set_request, method="POST", path="/")
		user = self._user()
		with patch.dict(frappe.conf, REQUEST_HOST_URL_CONF):
			for rp_id, origin in ((RP_ID, f"https://{SPOOFED_HOST}"), (SPOOFED_HOST, ORIGIN)):
				with self.subTest(rp_id=rp_id, origin=origin):
					set_request(
						method="POST", path="/", headers=SPOOFED_HOST_HEADERS, base_url=SPOOFED_BASE_URL
					)
					sign_in(user)
					self._seed_sudo(user)
					begun = registration.begin_registration(flow="explicit")
					self.assertEqual(begun["options"]["rp"]["id"], RP_ID)
					credential = SoftAuthenticator(seed=f"spoofed-{rp_id}").registration(
						challenge_b64=begun["options"]["challenge"],
						rp_id=rp_id,
						origin=origin,
						credprops_rk=True,
					)
					set_request(
						method="POST", path="/", headers=SPOOFED_HOST_HEADERS, base_url=SPOOFED_BASE_URL
					)
					with self.assertRaises(CeremonyFailed):
						registration.verify_registration(begun["state_id"], credential)
					self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def test_cross_account_credential_id_rejected(self):
		user_a = self._user()
		begun_a, credential_a, _ = self._register(user_a)
		registration.verify_registration(begun_a["state_id"], credential_a)

		# user B attempts to register the SAME credential id (hijack) → refused
		user_b = self._user()
		begun_b, credential_b, _ = self._register(user_b, seed="primary")
		self.assertEqual(credential_b["id"], credential_a["id"])
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration(begun_b["state_id"], credential_b)

	def test_verify_rechecks_cap_against_current_credentials(self):
		"""A ceremony begun below the cap cannot insert after another credential wins."""
		user = self._user()
		frappe.db.set_single_value("Passkey Settings", "passkey_max_per_user", 1)
		self.addCleanup(
			frappe.db.set_single_value,
			"Passkey Settings",
			"passkey_max_per_user",
			self._snapshot.get("passkey_max_per_user") or 10,
		)
		flush_settings_cache()
		self.addCleanup(flush_settings_cache)

		begun, credential, _auth = self._register(user, seed="stale-cap")
		make_credential(user)

		with self.assertRaises(frappe.ValidationError):
			registration.verify_registration(begun["state_id"], credential)
		self.assertEqual(frappe.db.count("WebAuthn Credential", {"user": user}), 1)

	def test_duplicate_uses_savepoint_and_preserves_unrelated_work(self):
		user = self._user()
		begun, credential, _auth = self._register(user, seed="savepoint-duplicate")
		registration.verify_registration(begun["state_id"], credential)

		frappe.db.set_value("User", user, "first_name", "Savepoint Sentinel")
		savepoints = []
		rollbacks = []
		original_savepoint = frappe.db.savepoint
		original_rollback = frappe.db.rollback

		def savepoint_spy(name):
			savepoints.append(name)
			return original_savepoint(name)

		def rollback_spy(*, save_point=None, **kwargs):
			rollbacks.append(save_point)
			return original_rollback(save_point=save_point, **kwargs)

		frappe.db.savepoint = savepoint_spy
		frappe.db.rollback = rollback_spy
		self.addCleanup(setattr, frappe.db, "savepoint", original_savepoint)
		self.addCleanup(setattr, frappe.db, "rollback", original_rollback)

		begun2, credential2, _auth2 = self._register(user, seed="savepoint-duplicate")
		with self.assertRaises(frappe.AuthenticationError):
			registration.verify_registration(begun2["state_id"], credential2)

		self.assertIn(registration.REGISTRATION_INSERT_SAVEPOINT, savepoints)
		self.assertEqual(rollbacks, [registration.REGISTRATION_INSERT_SAVEPOINT])
		self.assertEqual(frappe.db.get_value("User", user, "first_name"), "Savepoint Sentinel")

	# ---- sudo gating -------------------------------------------------

	def test_registration_requires_sudo_window(self):
		user = self._user()
		sign_in(user)
		state.clear_sudo_window(frappe.session.sid)
		# a hijacked session with no fresh re-auth cannot mint a passwordless credential
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="explicit")

	def test_registration_begin_gates_cint_string_settings(self):
		with self.assertRaises(frappe.AuthenticationError):
			registration._require_any_login_mode(
				frappe._dict(login_with_passkey="0", passkey_as_second_factor="0")
			)

		user = self._user()
		sign_in(user)
		self._seed_sudo(user, seeded_by="external")
		settings = frappe._dict(
			login_with_passkey="1",
			passkey_allow_first_enrollment_on_external_login="0",
		)
		with self.assertRaises(PasskeyConfirmationRequired):
			registration._require_sudo_for_registration(settings, user, "explicit")

	def test_conditional_create_requires_password_seeded_window(self):
		user = self._user()
		sign_in(user)
		# a passkey-seeded window is NOT the just-typed-password freshness proof
		self._seed_sudo(user, seeded_by="passkey")
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="conditional_create")
		# a password-seeded window lets the silent upgrade proceed
		self._seed_sudo(user, seeded_by="password")
		begun = registration.begin_registration(flow="conditional_create")
		self.assertIn("state_id", begun)
		self.assertEqual(begun["options"]["authenticatorSelection"]["residentKey"], "preferred")

	def test_conditional_create_needs_the_setting_on(self):
		"""Off is enforced by the server, so a caller can't pick the calmer "your browser saved a
		passkey" email on a site that turned Conditional Create off."""
		saved = frappe.db.get_single_value("Passkey Settings", "passkey_conditional_create")
		self.addCleanup(flush_settings_cache)
		self.addCleanup(frappe.db.set_single_value, "Passkey Settings", "passkey_conditional_create", saved)

		def turn(value):
			frappe.db.set_single_value("Passkey Settings", "passkey_conditional_create", value)
			flush_settings_cache()

		user = self._user()
		sign_in(user)
		self._seed_sudo(user, seeded_by="password")
		turn(0)
		with self.assertRaisesRegex(CeremonyFailed, "Conditional Create is off"):
			registration.begin_registration(flow="conditional_create")
		self.assertIn("state_id", registration.begin_registration(flow="explicit"))

		# Begun while on, then turned off: the verify is refused and nothing is saved.
		turn(1)
		begun, credential, _auth = self._register(user, seed="conditional-off", flow="conditional_create")
		turn(0)
		with self.assertRaisesRegex(CeremonyFailed, "Conditional Create is off"):
			registration.verify_registration(begun["state_id"], credential)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def test_added_email_says_when_the_browser_saved_the_passkey(self):
		"""A Conditional Create passkey (the browser saved it after a password sign-in) gets its
		own "added" wording; an explicit add keeps the plain one. Both say where to remove it."""
		frappe.db.set_single_value("Passkey Settings", "passkey_notify_on_change", 1)
		flush_settings_cache()
		page = '(<a href="https://erp.example.com/passkeys">https://erp.example.com/passkeys</a>)'
		expected = {
			"explicit": "A new passkey “Laptop” was just added to your account on erp.example.com"
			" (from IP 203.0.113.7). If this wasn't you, remove it on your My Passkeys page"
			f" {page} and change your password immediately.",
			"conditional_create": "Your browser saved a passkey “Laptop” for your account on"
			" erp.example.com (from IP 203.0.113.7) after you signed in with your password. Next time"
			" you can sign in with it. If you didn't just sign in, remove it on your My"
			f" Passkeys page {page} and change your password.",
		}
		# Restored, never deleted: a later Activity Log insert on v15 reads frappe.local.request_ip.
		self.addCleanup(setattr, frappe.local, "request_ip", getattr(frappe.local, "request_ip", None))
		frappe.local.request_ip = "203.0.113.7"
		for flow, body in expected.items():
			with (
				self.subTest(flow=flow),
				patch.dict(frappe.conf, {"host_name": "https://erp.example.com"}),
				patch("frappe.sendmail") as sendmail,
			):
				begun, credential, _auth = self._register(self._user(), seed=f"added-email-{flow}", flow=flow)
				registration.verify_registration(begun["state_id"], credential, label="Laptop")
				self.assertEqual(sendmail.call_count, 1)
				self.assertEqual(sendmail.call_args.kwargs["message"], body)

	def test_external_login_bootstrap_allows_only_first_enrollment(self):
		"""External-login bootstrap, BOTH directions: an external-seeded window
		(email-link / OAuth / social class) authorizes ONLY a first explicit
		enrollment (zero existing credentials) and records the risk event; the
		moment the user holds ≥1 credential the SAME external window is refused —
		management-grade (password/passkey/reauth) sudo is then required. A recovery
		login must never silently mint general enrollment power."""
		user = self._user()
		sign_in(user)
		# the allow knob defaults on; pin it explicitly + restore (setUp does not).
		self.addCleanup(flush_settings_cache)
		self.addCleanup(
			frappe.db.set_single_value,
			"Passkey Settings",
			"passkey_allow_first_enrollment_on_external_login",
			self._snapshot.get("passkey_allow_first_enrollment_on_external_login") or 0,
		)
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 1)
		flush_settings_cache()

		# direction 1 — zero credentials + external window → first enrollment is allowed,
		# and the external-login-bootstrap risk event is recorded.
		self._seed_sudo(user, seeded_by="external")
		before = activity_log_count({"user": user})
		begun = registration.begin_registration(flow="explicit")
		self.assertIn("state_id", begun)
		self.assertGreater(activity_log_count({"user": user}), before)
		contents = set(frappe.get_all("Activity Log", filters={"user": user}, pluck="content"))
		self.assertIn("passkeys:external_login_enrollment", contents)

		# persist that first credential so the user now holds ≥1 enabled passkey
		auth = SoftAuthenticator(seed="external-bootstrap")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, credprops_rk=True
		)
		registration.verify_registration(begun["state_id"], credential)

		# direction 2 — with ≥1 credential the SAME external window no longer bootstraps:
		# a second enrollment demands management-grade sudo.
		self._seed_sudo(user, seeded_by="external")
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="explicit")

	def test_impersonated_session_cannot_register(self):
		# Impersonation seeds an external window, which would otherwise pass the
		# first-enrollment bootstrap for a user with no passkey.
		user = self._user()
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 1)
		flush_settings_cache()
		begun, credential, _auth = self._register(user, seeded_by="external")
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		with self.assertRaises(frappe.PermissionError):
			registration.begin_registration(flow="explicit")
		with self.assertRaises(frappe.PermissionError):
			registration.verify_registration(begun["state_id"], credential)
		self.assertFalse(frappe.db.exists("WebAuthn Credential", {"user": user}))

	def test_external_bootstrap_race_after_consume_is_terminal(self):
		user = self._user()
		sign_in(user)
		self.addCleanup(flush_settings_cache)
		self.addCleanup(
			frappe.db.set_single_value,
			"Passkey Settings",
			"passkey_allow_first_enrollment_on_external_login",
			self._snapshot.get("passkey_allow_first_enrollment_on_external_login") or 0,
		)
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 1)
		flush_settings_cache()

		self._seed_sudo(user, seeded_by="external")
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed="external-bootstrap-race")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id=RP_ID,
			origin=ORIGIN,
			credprops_rk=True,
		)
		make_credential(user)

		with self.assertRaises(frappe.AuthenticationError) as ctx:
			registration.verify_registration(begun["state_id"], credential)
		self.assertNotIsInstance(ctx.exception, PasskeyConfirmationRequired)
		self.assertIn("begin again", str(ctx.exception))
		with self.assertRaises(CeremonyExpired):
			registration.verify_registration(begun["state_id"], credential)

	def test_external_login_bootstrap_refused_when_knob_off(self):
		"""Even a first enrollment is refused from an external window when
		``passkey_allow_first_enrollment_on_external_login`` is off — the bootstrap is an
		opt-in allowance, not a default."""
		user = self._user()
		sign_in(user)
		self.addCleanup(flush_settings_cache)
		self.addCleanup(
			frappe.db.set_single_value,
			"Passkey Settings",
			"passkey_allow_first_enrollment_on_external_login",
			self._snapshot.get("passkey_allow_first_enrollment_on_external_login") or 0,
		)
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 0)
		flush_settings_cache()

		self._seed_sudo(user, seeded_by="external")
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="explicit")

	def test_external_login_bootstrap_refused_in_second_factor_only_mode(self):
		"""A social/email-only user cannot enroll into a state where that same
		login is vetoed and no first-factor passkey route exists."""
		user = self._user()
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 0)
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 1)
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 1)
		flush_settings_cache()
		sign_in(user)
		self._seed_sudo(user, seeded_by="external")
		with self.assertRaises(PasskeyConfirmationRequired):
			registration.begin_registration(flow="explicit")

	def test_explicit_flow_requests_resident_key_required(self):
		user = self._user()
		begun, _credential, _auth = self._register(user)
		self.assertEqual(begun["options"]["authenticatorSelection"]["residentKey"], "required")

	def test_explicit_flow_without_credprops_stores_discoverable_yes(self):
		"""An explicit-flow success with NO credProps (Safari ships none) still
		stored a discoverable credential — the flow pins residentKey="required", so
		``discoverable`` must be "Yes" even though ``result.discoverable`` is
		"Unknown". Before the fix it stored "Unknown"."""
		user = self._user()
		sign_in(user)
		self._seed_sudo(user, "password")
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed="s11-no-credprops")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN
		)  # credprops_rk defaults to None → clientExtensionResults == {}
		self.assertEqual(credential["clientExtensionResults"], {})  # sanity: Safari case
		result = registration.verify_registration(begun["state_id"], credential)
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", result["name"], "discoverable"), "Yes")

	def test_rp_change_between_verification_and_insert_creates_no_row(self):
		from unittest.mock import patch

		from passkeys import engine
		from passkeys.errors import CeremonyExpired

		user = self._user()
		begun, credential, _ = self._register(user, seed=frappe.generate_hash())
		verify = engine.verify_registration

		def change_after_verify(**kwargs):
			result = verify(**kwargs)
			frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")
			return result

		with (
			patch.object(engine, "verify_registration", side_effect=change_after_verify),
			self.assertRaises(CeremonyExpired),
		):
			registration.verify_registration(begun["state_id"], credential)
		self.assertEqual(frappe.db.count("WebAuthn Credential", {"user": user}), 0)

	def test_external_bootstrap_accepts_stale_only_and_signal_uses_current_rp(self):
		from passkeys.tests.factories import make_credential

		user = self._user()
		stale = make_credential(user, rp_id="old.example.com")
		frappe.db.set_single_value("Passkey Settings", "passkey_allow_first_enrollment_on_external_login", 1)
		flush_settings_cache()
		begun, credential, _ = self._register(user, seed=frappe.generate_hash(), seeded_by="external")
		result = registration.verify_registration(begun["state_id"], credential)
		self.assertEqual(result["signal"]["rp_id"], RP_ID)
		self.assertNotIn(stale.credential_id, result["signal"]["credential_ids"])
		self.assertEqual(len(result["signal"]["credential_ids"]), 1)
