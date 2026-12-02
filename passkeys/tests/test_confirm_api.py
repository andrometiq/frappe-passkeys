# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Action-confirmation / "passkey signing" battery on the live bench. Drives the
full confirm ceremony end to end with the
soft authenticator — begin_confirmation → UV assertion → verify_confirmation →
single-use grant — and pins the grant-binding invariants (single-use, ≤180 s,
user+sid+action+payload bound, server-computed hash authority, UV-required), the
public ``@passkey_protected`` decorator + 401 retry contract, and the
``reauth_password`` password-fallback reconciliation (improvisation 1)."""

import datetime
import enum
import hashlib
import itertools
import json
from decimal import Decimal
from unittest.mock import patch

import frappe
import redis
from frappe.auth import CookieManager
from frappe.utils import set_request

from passkeys import confirm, notifications, session, state
from passkeys.api import registration
from passkeys.errors import (
	BrowserSessionRequired,
	CeremonyExpired,
	CeremonyFailed,
	ImpersonatedSessionRefused,
	PasskeyConfirmationRequired,
)
from passkeys.tests.compat import (
	REQUEST_HOST_URL_CONF,
	SPOOFED_BASE_URL,
	SPOOFED_HOST,
	SPOOFED_HOST_HEADERS,
	IntegrationTestCase,
	PinnedSiteRp,
	WebAuthnAssertMixin,
	arrange_mode_floor,
	arrange_settings,
	is_signed_out_by_frappe,
	present_grant,
)
from passkeys.tests.factories import (
	make_credential,
	make_handle,
	make_too_deep_json,
	make_too_deep_mapping,
	make_user,
	sign_in,
)
from passkeys.tests.soft_authenticator import SoftAuthenticator, b64url, b64url_decode

RP_ID = "example.com"
ORIGIN = "https://example.com"
PWD = "Secret_passw0rd_9x!"
# As JSON sends them: the protected method types each one.
TYPED_RAW_PARAMS = {
	"amount": 250,
	"day": "2026-12-01",
	"at": "2026-12-01 10:30:00",
	"when": "10:30:00",
	"price": 250.75,
}


class ConfirmationTest(WebAuthnAssertMixin, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		# A login mode must be on for `_enroll`'s begin_registration (gates
		# registration on any-mode-on); confirm.* itself is mode-independent,
		# but enrolling the test credential to confirm with needs a mode. Hermetic —
		# don't depend on ambient Passkey Settings state (mirrors RegistrationCeremonyTest).
		arrange_settings(
			self,
			passkey_rp_id=RP_ID,
			passkey_origins=ORIGIN,
			passkey_sign_count_hard_fail=0,
			login_with_passkey=1,
		)
		self._ip = frappe.generate_hash(length=12)
		self.addCleanup(frappe.set_user, "Administrator")

	# -- fixtures -----------------------------------------------------------

	@property
	def sid(self) -> str:
		return frappe.session.sid

	def _user(self, *, with_password=False) -> str:
		return make_user(self, password=PWD if with_password else None)

	def _enroll(self, user, seed="c1", uv=True) -> SoftAuthenticator:
		"""Enroll one real credential for ``user`` (real crypto for verify).
		``uv=False`` registers a ``uv_initialized=0`` credential (the
		conditional-create-style population)."""
		sign_in(user)
		state.set_sudo_window(self.sid, {"v": 1, "user": user, "seeded_by": "password"}, ttl=600)
		self._request("/api/method/passkeys.api.registration.begin_registration")
		begun = registration.begin_registration(flow="explicit")
		auth = SoftAuthenticator(seed=f"{seed}-{self._ip}")
		credential = auth.registration(
			challenge_b64=begun["options"]["challenge"],
			rp_id=RP_ID,
			origin=ORIGIN,
			uv=uv,
			credprops_rk=True,
		)
		registration.verify_registration(begun["state_id"], credential)
		handle = frappe.db.get_value("WebAuthn User Handle", {"user": user}, "handle")
		auth.user_handle = b64url_decode(handle)
		return auth

	# -- request harness ----------------------------------------------------

	def _request(self, path, *, grant_header=None, headers=(), base_url=None):
		grant = [("X-Passkey-Grant", grant_header)] if grant_header else []
		set_request(method="POST", path=path, headers=[*headers, *grant] or None, base_url=base_url)
		frappe.local.cookie_manager = CookieManager()
		frappe.local.request_ip = self._ip
		frappe.local.form_dict = frappe._dict()
		frappe.local.response = frappe._dict()

	def _begin(self, action, *, params=None, payload_hash=None, headers=(), base_url=None):
		self._request("/api/method/passkeys.confirm.begin_confirmation", headers=headers, base_url=base_url)
		return confirm.begin_confirmation(action, params=params, payload_hash=payload_hash)

	def _verify(self, state_id, credential, *, headers=(), base_url=None):
		self._request("/api/method/passkeys.confirm.verify_confirmation", headers=headers, base_url=base_url)
		return confirm.verify_confirmation(state_id, credential)

	def _attach_grant(self, token):
		present_grant(token)

	# ======================================================================
	# full round-trip: begin -> get -> verify -> grant
	# ======================================================================

	def test_full_confirmation_round_trip_mints_grant(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)

		begun = self._begin("myapp.release_payment", params={"payment_id": "PAY-1"})
		self.assertEqual(begun["options"]["userVerification"], "required")
		self.assertIn("passkey", begun["methods"])
		self.assertEqual(begun["payload_fingerprint"], session.payload_hash({"payment_id": "PAY-1"}))

		credential = self._assert(auth, begun["options"], uv=True, sign_count=5)
		out = self._verify(begun["state_id"], credential)
		token = out["grant"]
		self.assertTrue(token)

		# the grant authorizes exactly this action + payload for this session.
		self._attach_grant(token)
		self.assertTrue(session.consume_action_grant(user, "myapp.release_payment", {"payment_id": "PAY-1"}))

	def test_malformed_credential_envelope_is_rejected_before_consume(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		good = self._assert(auth, begun["options"], sign_count=5)
		cases = (
			("non-dict response", {"response": 1}),
			("null client data", {"response": {"clientDataJSON": b64url(b"null")}}),
			("list client data", {"response": {"clientDataJSON": b64url(b"[]")}}),
			("scalar client data", {"response": {"clientDataJSON": b64url(b"1")}}),
		)
		for label, malformed in cases:
			with self.subTest(label=label):
				with self.assertRaises(CeremonyFailed) as ctx:
					self._verify(begun["state_id"], malformed)
				self.assertEqual(str(ctx.exception), "Passkey could not be verified.")

		self.assertTrue(self._verify(begun["state_id"], good)["grant"])

	def test_confirmation_engine_failures_answer_ceremony_failed(self):
		"""Every engine rejection answers the documented CeremonyFailed, not its own class
		name as exc_type, and keeps the caller signed in."""
		from passkeys import engine

		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		for failure_class in (
			engine.InvalidClientData,
			engine.AuthenticationVerificationFailed,
			engine.BackupFlagViolation,
			engine.SignCounterViolation,
		):
			with self.subTest(failure_class=failure_class.__name__):
				begun = self._begin("myapp.act", params={"x": 1})
				credential = self._assert(auth, begun["options"])
				with (
					patch("passkeys.engine.verify_authentication", side_effect=failure_class("cause")),
					self.assertRaises(CeremonyFailed) as rejected,
				):
					self._verify(begun["state_id"], credential)
				self.assertIs(type(rejected.exception), CeremonyFailed)
				self.assertIsInstance(rejected.exception.__cause__, failure_class)
				self.assertFalse(is_signed_out_by_frappe(rejected.exception))
				self.assertEqual(frappe.session.user, user)

	def test_spoofed_host_headers_never_widen_the_accepted_origins_or_rp_id(self):
		"""RP ID and origins come from pinned settings only, never from the request: a
		confirmation made on a sibling subdomain, or for another RP ID, mints no grant even
		when Host and X-Forwarded-Host name it."""
		self.addCleanup(set_request, method="POST", path="/")
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		with (
			patch.dict(frappe.conf, REQUEST_HOST_URL_CONF),
			patch.object(session, "mint_action_grant", wraps=session.mint_action_grant) as mint,
		):
			for rp_id, origin in ((RP_ID, f"https://{SPOOFED_HOST}"), (SPOOFED_HOST, ORIGIN)):
				with self.subTest(rp_id=rp_id, origin=origin):
					begun = self._begin(
						"myapp.act", params={"x": 1}, headers=SPOOFED_HOST_HEADERS, base_url=SPOOFED_BASE_URL
					)
					self.assertEqual(begun["options"]["rpId"], RP_ID)
					credential = auth.assertion(
						challenge_b64=begun["options"]["challenge"], rp_id=rp_id, origin=origin
					)
					with self.assertRaises(CeremonyFailed):
						self._verify(
							begun["state_id"],
							credential,
							headers=SPOOFED_HOST_HEADERS,
							base_url=SPOOFED_BASE_URL,
						)
		mint.assert_not_called()

	def test_lower_sign_count_is_flagged_or_refused_by_setting_and_a_replay_is_refused(self):
		"""Hard-fail on Sign Count Regression at confirmation: off, a lower counter mints the
		grant, flags the passkey and emails its owner; on, it is refused. An equal non-zero
		counter is always refused, and the stored counter never moves down."""
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		cases = (
			(0, 100, 5, True),  # default: a lower counter proceeds, flagged, owner emailed
			(1, 100, 5, False),  # hard-fail: refused, nothing flagged or emailed
			(0, 7, 7, False),  # an equal non-zero counter: refused whatever the setting
		)
		for hard_fail, stored, asserted, proceeds in cases:
			with self.subTest(hard_fail=hard_fail, stored=stored, asserted=asserted):
				arrange_settings(self, passkey_sign_count_hard_fail=hard_fail)
				frappe.db.set_value(
					"WebAuthn Credential", name, {"sign_count": stored, "flagged": 0}, update_modified=False
				)
				begun = self._begin("myapp.act", params={"x": 1})
				credential = self._assert(auth, begun["options"], uv=True, sign_count=asserted)
				with (
					patch("passkeys.notifications.notify_credential_flagged") as notify,
					patch.object(session, "mint_action_grant", wraps=session.mint_action_grant) as mint,
				):
					if proceeds:
						self.assertTrue(self._verify(begun["state_id"], credential)["grant"])
					else:
						with self.assertRaises(CeremonyFailed):
							self._verify(begun["state_id"], credential)
				self.assertEqual(mint.called, proceeds)
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "sign_count"), stored)
				self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "flagged"), int(proceeds))
				self.assertEqual(notify.called, proceeds)

	def test_grant_issuance_and_consumption_write_activity_log(self):
		"""Every grant issuance/consumption leaves an Activity Log row —
		routed through notifications._activity_log, not just a logger line."""
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		# verify_confirmation MINTS the grant (a grant_issued row)...
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		# ...then consume it (a grant_consumed row).
		self._attach_grant(token)
		self.assertTrue(session.consume_action_grant(user, "myapp.act", {"x": 1}))
		contents = set(frappe.get_all("Activity Log", filters={"user": user}, pluck="content"))
		self.assertIn("passkeys:grant_issued", contents)
		self.assertIn("passkeys:grant_consumed", contents)

	def test_a_deadlock_on_the_grant_audit_row_fails_the_ceremony(self):
		"""The database has rolled the request back: issuing or consuming a grant raises the
		deadlock, so the confirmed action never runs on its own fresh transaction. Any other audit
		failure is logged and the grant still works."""
		user = self._user()
		sign_in(user)
		params = {"x": 1}

		def mint():
			return session.mint_action_grant(
				user, "myapp.act", session.payload_hash(params), method="passkey"
			)

		def audit_fails(error):
			return patch.object(notifications, "_activity_log", side_effect=error)

		deadlock = frappe.QueryDeadlockError("Deadlock found when trying to get lock")
		with patch("frappe.log_error") as log_error:
			with audit_fails(deadlock), self.assertRaises(frappe.QueryDeadlockError):
				mint()
			self._attach_grant(mint())
			with audit_fails(deadlock), self.assertRaises(frappe.QueryDeadlockError):
				session.consume_action_grant(user, "myapp.act", params)
			log_error.assert_not_called()

			with audit_fails(RuntimeError("audit down")):
				self._attach_grant(mint())
				self.assertTrue(session.consume_action_grant(user, "myapp.act", params))
			self.assertEqual(log_error.call_count, 2)

	def test_the_store_holds_no_raw_session_id(self):
		"""Reading the app's Redis keys (a SCAN, a backup, a monitoring tool) reveals no live
		session id; the sudo window, both ceremonies and the grant still work end to end."""
		user = self._user()
		auth = self._enroll(user)  # signed in, with a password-seeded sudo window
		sid = self.sid
		begun = self._begin("myapp.act", params={"x": 1})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"], sign_count=5))["grant"]
		pending = self._begin("myapp.act", params={"x": 2})
		self._request("/api/method/passkeys.api.registration.begin_registration")
		adding = registration.begin_registration(flow="explicit")

		stored = {
			key: _raw_value(key) for key in frappe.cache.scan_iter(match=frappe.cache.make_key("passkeys:*"))
		}
		self.assertEqual([key for key, value in stored.items() if sid.encode() in key + value], [])
		for name in (
			state.sudo_window_name(sid),
			state.GRANT_PREFIX + hashlib.sha256(token.encode()).hexdigest(),
			state.CEREMONY_PREFIX + pending["state_id"],
			state.CEREMONY_PREFIX + adding["state_id"],
		):
			self.assertIn(state._make_key(name), stored)

		self.assertTrue(session.has_management_sudo(user))
		self._attach_grant(token)
		self.assertTrue(session.consume_action_grant(user, "myapp.act", {"x": 1}))
		self.assertTrue(
			self._verify(pending["state_id"], self._assert(auth, pending["options"], sign_count=6))["grant"]
		)
		second = SoftAuthenticator(seed=f"c2-{self._ip}").registration(
			challenge_b64=adding["options"]["challenge"], rp_id=RP_ID, origin=ORIGIN, credprops_rk=True
		)
		self._request("/api/method/passkeys.api.registration.verify_registration")
		self.assertTrue(registration.verify_registration(adding["state_id"], second)["name"])

	# ======================================================================
	# grant is single-use
	# ======================================================================

	def test_grant_is_single_use(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]

		self._attach_grant(token)
		self.assertTrue(session.consume_action_grant(user, "myapp.act", {"x": 1}))
		# second use is refused (atomic consume burned it)
		self._attach_grant(token)
		self.assertFalse(session.consume_action_grant(user, "myapp.act", {"x": 1}))

	# ======================================================================
	# grant TTL is the pinned 180 s cap (Redis ex is the sole authority)
	# ======================================================================

	def test_grant_ttl_is_capped_at_180s(self):
		self.assertEqual(state.GRANT_TTL, 180)
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		# the stored key carries a positive TTL <= 180 (never a stored `at` re-derivation)
		key = state._make_key(state.GRANT_PREFIX + hashlib.sha256(token.encode()).hexdigest())
		self.assertTrue(0 < frappe.cache.ttl(key) <= 180)

	# ======================================================================
	# payload + sid + action binding
	# ======================================================================

	def test_grant_does_not_authorize_a_different_action(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("action.A", params={"id": 1})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._attach_grant(token)
		# same session + payload, WRONG action ⇒ refused
		self.assertFalse(session.consume_action_grant(user, "action.B", {"id": 1}))

	def test_grant_does_not_authorize_a_different_payload(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.pay", params={"amount": 100})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._attach_grant(token)
		self.assertFalse(session.consume_action_grant(user, "myapp.pay", {"amount": 200}))

	def test_grant_does_not_authorize_a_different_session(self):
		user = self._user()
		# a grant bound to a foreign sid is unusable from the current session.
		token = frappe.generate_hash()
		state.store_grant(
			hashlib.sha256(token.encode()).hexdigest(),
			{
				"v": 1,
				"user": user,
				"sid_hash": state.sid_hash("some-other-sid"),
				"action": "myapp.act",
				"method": "passkey",
				"payload_hash": session.payload_hash({"x": 1}),
			},
		)
		sign_in(user)
		self._request("/api/method/x")
		self._attach_grant(token)
		self.assertFalse(session.consume_action_grant(user, "myapp.act", {"x": 1}))

	# ======================================================================
	# server computes the hash — a client-supplied hash is ignored / rejected
	# ======================================================================

	def test_server_computes_payload_hash_from_raw_params(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		# the client sends RAW params; the fingerprint is the SERVER's canonical hash
		begun = self._begin("myapp.pay", params={"b": 2, "a": 1})
		self.assertEqual(begun["payload_fingerprint"], session.payload_hash({"a": 1, "b": 2}))
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		# the minted grant is bound to that server hash — real kwargs authorize it
		self._attach_grant(token)
		self.assertTrue(session.consume_action_grant(user, "myapp.pay", {"a": 1, "b": 2}))

	def test_params_and_payload_hash_are_mutually_exclusive(self):
		user = self._user()
		self._enroll(user)
		sign_in(user)
		with self.assertRaises(frappe.ValidationError):
			self._begin("myapp.pay", params={"a": 1}, payload_hash="deadbeef")

	def test_confirmation_action_must_be_one_printable_line(self):
		user = self._user(with_password=True)
		self._enroll(user)
		sign_in(user)
		for action in (
			"myapp.act\n2026-12-01 09:00:00,000 INFO passkeys passkey grant consumed: action=x user=y method=passkey",
			"myapp.act\rx",
			"myapp.act\x00",
			"myapp.act\u2028x",
			"myapp.act\x85x",
			"myapp.act\u202ex",
			"myapp.act\tx",
		):
			with self.subTest(action=action), self.assertRaises(frappe.ValidationError):
				self._begin(action, params={"x": 1})
		forged = "myapp.act\nx"  # a policy that takes the password, so only the action check refuses
		confirm.register_action(confirm.ActionPolicy(action=forged, allow_password_fallback=True))
		self.addCleanup(confirm._ACTION_POLICIES.pop, forged, None)
		with self.subTest(action=forged, path="reauth"), self.assertRaises(frappe.ValidationError):
			self._reauth(PWD, action=forged, payload_fingerprint=session.payload_hash({"x": 1}))
		self.assertIn("state_id", self._begin(" myapp.act ", params={"x": 1}))
		contents = frappe.get_all("Activity Log", filters={"user": user}, pluck="content")
		self.assertNotIn("passkeys:grant_issued", contents)

	def test_confirmation_strings_are_bounded_before_anything_is_stored(self):
		user = self._user(with_password=True)
		self._enroll(user)
		sign_in(user)
		longest = "myapp." + "a" * 134  # 140 characters, the documented limit
		fingerprint = session.payload_hash({})
		manage = session.MANAGE_ACTION
		refusals = {
			"begin, action too long": lambda: self._begin(longest + "a", params={"x": 1}),
			"begin, hash too long": lambda: self._begin(longest, payload_hash="0" * 100_000),
			"begin, hash one digit short": lambda: self._begin(longest, payload_hash=fingerprint[:-1]),
			"begin, hash not hex": lambda: self._begin(longest, payload_hash="g" * 64),
			"begin, hash upper case": lambda: self._begin(longest, payload_hash=fingerprint.upper()),
			"reauth, action too long": lambda: self._reauth(
				PWD, action=longest + "a", payload_fingerprint=fingerprint
			),
			"reauth, fingerprint too long": lambda: self._reauth(
				PWD, action=manage, payload_fingerprint="0" * 100_000
			),
			"reauth, fingerprint not hex": lambda: self._reauth(
				PWD, action=manage, payload_fingerprint="z" * 64
			),
		}
		with (
			patch.object(state, "store_ceremony", wraps=state.store_ceremony) as store_ceremony,
			patch.object(state, "store_grant", wraps=state.store_grant) as store_grant,
		):
			for label, refused in refusals.items():
				with self.subTest(label), self.assertRaises(frappe.ValidationError):
					refused()
			store_ceremony.assert_not_called()
			store_grant.assert_not_called()
		self.assertIn("state_id", self._begin(longest, payload_hash=fingerprint))
		self.assertIn("grant", self._reauth(PWD, action=manage, payload_fingerprint=fingerprint))

	def test_confirmation_params_must_be_a_mapping(self):
		user = self._user()
		self._enroll(user)
		sign_in(user)
		for label, malformed in (
			("invalid JSON", "{"),
			("encoded null", "null"),
			("encoded list", "[]"),
			("decoded list", []),
			("decoded scalar", 1),
			("encoded, nested too deeply to parse", make_too_deep_json()),
			("decoded, nested too deeply to hash", make_too_deep_mapping()),
			("encoded, a lone surrogate", '{"a": "\\ud800"}'),
			("decoded, a lone surrogate", {"a": "\ud800"}),
		):
			with self.subTest(label=label):
				with self.assertRaises(frappe.ValidationError):
					self._begin("myapp.pay", params=malformed)

		begun = self._begin("myapp.pay", params=None)
		self.assertEqual(begun["payload_fingerprint"], session.payload_hash({}))

	def test_a_lied_fingerprint_mints_a_grant_the_consumer_rejects(self):
		# correctness contract: echoing a bogus payload_hash only mints a grant
		# bound to that bogus hash — recomputation from real kwargs refuses it.
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.pay", payload_hash="0" * 64)  # verbatim echo (a lie)
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._attach_grant(token)
		# the decorator recomputes sha256(canonical_json(real kwargs)) ≠ "000…0"
		self.assertFalse(session.consume_action_grant(user, "myapp.pay", {"amount": 100}))

	# ======================================================================
	# UV-absent assertion is refused (confirmation requires UV)
	# ======================================================================

	def test_uv_absent_assertion_refused(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		no_uv = self._assert(auth, begun["options"], uv=False)
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], no_uv)

	def test_uv_uninitialized_without_password_window_refused_no_grant(self):
		"""Regression (uninitialized-UV row): while
		``uv_initialized=0`` the assertion's UV bit MUST NOT count as a
		verification factor. Without a password-seeded sudo window, the consumed
		ceremony fails terminally and no grant is minted."""
		user = self._user()
		auth = self._enroll(user, seed="uvgate-a", uv=False)
		sign_in(user)
		state.clear_sudo_window(self.sid)  # no password accompanied this session

		begun = self._begin("myapp.act", params={"x": 1})
		credential = self._assert(auth, begun["options"], uv=True)
		with self.assertRaises(frappe.AuthenticationError) as ctx:
			self._verify(begun["state_id"], credential)
		self.assertNotIsInstance(ctx.exception, PasskeyConfirmationRequired)
		self.assertIn("begin again", str(ctx.exception))
		with self.assertRaises(CeremonyExpired):
			self._verify(begun["state_id"], credential)
		# The flag did NOT flip on possession alone (L3 MUST NOT).
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 0)

	def test_uv_uninitialized_with_password_window_flips_and_mints(self):
		"""Regression, the sanctioned path: a password-seeded sudo
		window is the accompanying knowledge factor — the grant mints and
		``uv_initialized`` flips false→true."""
		user = self._user()
		auth = self._enroll(user, seed="uvgate-b", uv=False)
		sign_in(user)
		state.set_sudo_window(self.sid, {"v": 1, "user": user, "seeded_by": "password"}, ttl=600)

		begun = self._begin("myapp.act", params={"x": 1})
		out = self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True))
		self.assertTrue(out["grant"])
		name = frappe.db.get_value("WebAuthn Credential", {"user": user}, "name")
		self.assertEqual(frappe.db.get_value("WebAuthn Credential", name, "uv_initialized"), 1)

	def test_user_handle_of_another_user_is_refused(self):
		user = self._user()
		auth = self._enroll(user)
		other_handle = b64url(self._enroll(self._user(), seed="other").user_handle)
		sign_in(user)
		for handle in (other_handle, b64url(b"\x03" * 16)):
			with self.subTest(handle=handle):
				begun = self._begin("myapp.act", params={"x": 1})
				credential = self._assert(auth, begun["options"])
				credential["response"]["userHandle"] = handle
				with self.assertRaises(CeremonyFailed):
					self._verify(begun["state_id"], credential)

	def test_absent_user_handle_is_accepted(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		credential = self._assert(auth, begun["options"])
		credential["response"]["userHandle"] = None
		self.assertTrue(self._verify(begun["state_id"], credential)["grant"])

	def test_confirm_ceremony_is_single_use(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		credential = self._assert(auth, begun["options"])
		self._verify(begun["state_id"], credential)
		# replay the same state_id ⇒ CeremonyExpired
		with self.assertRaises(CeremonyExpired):
			self._verify(begun["state_id"], credential)

	def test_credential_disabled_after_begin_mints_no_grant(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.release_payment", params={"payment_id": "PAY-1"})
		credential = self._assert(auth, begun["options"], uv=True)
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "enabled", 0, update_modified=False)
		with patch.object(session, "mint_action_grant") as mint, self.assertRaises(CeremonyFailed):
			self._verify(begun["state_id"], credential)
		mint.assert_not_called()

	def test_state_minted_for_another_ceremony_mints_no_grant(self):
		"""A complete confirm record retyped to another ceremony is refused before the
		assertion is looked at; only ``confirm`` ceremonies mint grants. Counter 0 keeps each
		case clear of the replay check."""
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		for ceremony_type in ("login", "second_factor", "register"):
			with self.subTest(ceremony_type=ceremony_type):
				begun = self._begin("myapp.release_payment", params={"payment_id": "PAY-1"})
				record = state.consume_ceremony(begun["state_id"])
				state_id = state.store_ceremony({**record, "type": ceremony_type})
				credential = self._assert(auth, begun["options"], uv=True, sign_count=0)
				with patch.object(session, "mint_action_grant") as mint, self.assertRaises(CeremonyExpired):
					self._verify(state_id, credential)
				mint.assert_not_called()

	def test_verify_bound_to_originating_session(self):
		user_a = self._user()
		auth = self._enroll(user_a)
		sign_in(user_a)
		begun = self._begin("myapp.act", params={"x": 1})
		credential = self._assert(auth, begun["options"])
		# a different user cannot spend user_a's ceremony
		user_b = self._user()
		sign_in(user_b)
		with self.assertRaises(frappe.AuthenticationError):
			self._verify(begun["state_id"], credential)

	# ======================================================================
	# @passkey_protected decorator — the public API surface
	# ======================================================================

	def test_passkey_protected_refused_without_grant(self):
		user = self._user()
		self._enroll(user)
		sign_in(user)

		@confirm.passkey_protected(action="myapp.ship", bind_params=["order"])
		def ship(order=None):
			return {"shipped": order}

		self._request("/api/method/myapp.ship")
		with self.assertRaisesRegex(PasskeyConfirmationRequired, "Confirm it's you to continue."):
			ship(order="ORD-9")
		# the 401 body carries the SERVER-computed fingerprint for the client to echo
		self.assertEqual(
			frappe.local.response.get("payload_fingerprint"),
			session.payload_hash({"order": "ORD-9"}),
		)
		self.assertEqual(frappe.local.response.get("action"), "myapp.ship")

	def test_a_bound_parameter_that_cannot_be_hashed_is_refused(self):
		user = self._user()
		self._enroll(user)
		sign_in(user)

		@confirm.passkey_protected(action="myapp.unhashable", bind_params=["data"])
		def unhashable(data=None):
			self.fail("A parameter that cannot be hashed must not run the action")

		for label, data in (
			("nested too deeply", make_too_deep_mapping()),
			("an Enum", enum.Enum("Mode", ["FAST"]).FAST),
		):
			with self.subTest(label=label):
				self._request("/api/method/myapp.unhashable")
				with self.assertRaises(frappe.ValidationError):
					unhashable(data=data)
				self.assertIsNone(frappe.local.response.get("payload_fingerprint"))

	def test_browser_session_refusal_matches_the_surface(self):
		user = self._user()
		frappe.set_user(user)  # token-auth shape: sid is the user name

		@confirm.passkey_protected(action="myapp.browser-session")
		def action():
			self.fail("Token authentication must not run the action")

		for call in (
			action,
			lambda: confirm.begin_confirmation("myapp.browser-session"),
			lambda: confirm.verify_confirmation("missing", {}),
			lambda: confirm.reauth_password("unused", action="myapp.browser-session"),
		):
			with self.assertRaisesRegex(
				BrowserSessionRequired, "This action requires a signed-in browser session."
			):
				call()
		for call in (session.require_authed_user, lambda: confirm.reauth_password("unused")):
			with self.assertRaisesRegex(
				BrowserSessionRequired, "Passkey management requires a signed-in browser session."
			):
				call()

	def test_decorator_exposes_only_explicit_safe_display_metadata(self):
		user = self._user()
		sign_in(user)

		@confirm.passkey_protected(
			action="myapp.refund",
			bind_params=["payment_id", "internal_note"],
			display_label="Refund payment",
			display_params={"payment_id": "Payment"},
		)
		def refund(payment_id=None, internal_note=None):
			return payment_id, internal_note

		self._request("/api/method/myapp.refund")
		with self.assertRaises(PasskeyConfirmationRequired):
			refund(payment_id="PAY-7", internal_note="never expose this")
		self.assertEqual(frappe.local.response.get("action_label"), "Refund payment")
		self.assertEqual(
			frappe.local.response.get("parameter_summary"),
			[{"label": "Payment", "value": "PAY-7"}],
		)
		self.assertNotIn("never expose this", json.dumps(frappe.local.response))

	def test_a_failed_policy_publication_is_logged_to_the_file_not_the_error_log(self):
		# The 401 that follows rolls the request back, and an Error Log row with it.
		policy_ = confirm.ActionPolicy(action=f"myapp.cache-down.{frappe.generate_hash(length=8)}")
		with (
			patch.object(frappe.cache, "set", side_effect=redis.exceptions.ConnectionError("down")),
			patch("frappe.log_error") as log_error,
			patch("frappe.logger") as logger,
		):
			confirm._publish_action_policy(policy_)
		log_error.assert_not_called()
		logger.assert_called_once_with("passkeys")
		self.assertIs(logger.return_value.error.call_args.kwargs.get("exc_info"), True)

	def test_action_policy_survives_a_cross_worker_round_trip(self):
		user = self._user(with_password=True)
		sign_in(user)
		action = f"myapp.refund.{frappe.generate_hash(length=8)}"
		key = frappe.cache.make_key(confirm._action_policy_key(action))
		self.addCleanup(frappe.cache.delete, key)
		self.addCleanup(confirm._ACTION_POLICIES.pop, action, None)

		@confirm.passkey_protected(
			action=action,
			bind_params=["payment_id"],
			allow_password_fallback=True,
			display_label="Refund payment",
			display_params={"payment_id": "Payment"},
		)
		def refund(payment_id=None):
			return payment_id

		self._request("/api/method/myapp.refund")
		with self.assertRaises(PasskeyConfirmationRequired):
			refund(payment_id="PAY-9")
		fingerprint = frappe.local.response["payload_fingerprint"]

		# Simulate the ceremony landing on a worker that never imported the endpoint.
		confirm._ACTION_POLICIES.pop(action, None)
		begun = self._begin(action, payload_hash=fingerprint)
		self.assertIn("password", begun["methods"])
		self.assertEqual(begun["action_label"], "Refund payment")
		token = self._reauth(PWD, action=action, payload_fingerprint=fingerprint)["grant"]

		self._request("/api/method/myapp.refund", grant_header=token)
		self.assertEqual(refund(payment_id="PAY-9"), "PAY-9")

	def test_unknown_action_policy_fails_closed_without_password_fallback(self):
		user = self._user(with_password=True)
		sign_in(user)
		action = f"unknown.action.{frappe.generate_hash(length=8)}"
		begun = self._begin(action, params={})
		self.assertNotIn("password", begun["methods"])
		with self.assertRaises(frappe.AuthenticationError):
			self._reauth(PWD, action=action, payload_fingerprint=begun["payload_fingerprint"])

	def test_display_params_must_be_bound_params(self):
		with self.assertRaises(ValueError):
			confirm.passkey_protected(
				action="myapp.invalid-display",
				bind_params=["payment_id"],
				display_params={"secret": "Secret"},
			)

	def test_an_action_past_the_length_limit_is_refused_when_decorating(self):
		longest = "myapp." + "a" * 134  # 140 characters
		self.addCleanup(confirm._ACTION_POLICIES.pop, longest, None)
		confirm.passkey_protected(action=longest)
		for action in (longest + "a", ""):
			with self.subTest(length=len(action)):
				with self.assertRaisesRegex(ValueError, "1 to 140 characters"):
					confirm.passkey_protected(action=action)
				self.assertNotIn(action, confirm._ACTION_POLICIES)

	def test_bind_params_must_name_function_parameters(self):
		decorator = confirm.passkey_protected(action="myapp.misbound", bind_params=["payment_id"])
		with self.assertRaisesRegex(ValueError, "payment_id"):
			decorator(lambda payment=None: payment)

	def test_bind_params_resolve_through_kwargs(self):
		user = self._user()
		sign_in(user)

		@confirm.passkey_protected(action="myapp.pay", bind_params=["amount"])
		def pay(**kwargs):
			return kwargs

		self._request("/api/method/myapp.pay")
		with self.assertRaises(PasskeyConfirmationRequired):
			pay(amount=10)
		self.assertEqual(
			frappe.local.response.get("payload_fingerprint"), session.payload_hash({"amount": 10})
		)

	def _typed_release(self):
		"""A protected method with typed bound parameters, cast by hint as a whitelisted call is."""
		from frappe.utils.typing_validations import validate_argument_types

		def release(
			amount: float, day: datetime.date, at: datetime.datetime, when: datetime.time, price: Decimal
		):
			return "released"

		bound = ["amount", "day", "at", "when", "price"]
		return validate_argument_types(
			confirm.passkey_protected(action="myapp.typed", bind_params=bound)(release)
		)

	def test_typed_bound_params_match_a_grant_from_raw_params(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		release = self._typed_release()
		begun = self._begin("myapp.typed", params=TYPED_RAW_PARAMS)
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._request("/api/method/myapp.typed", grant_header=token)
		self.assertEqual(release(**TYPED_RAW_PARAMS), "released")

	def test_typed_bound_params_get_a_fingerprint_not_a_server_error(self):
		user = self._user()
		sign_in(user)
		release = self._typed_release()
		begun = self._begin("myapp.typed", params=TYPED_RAW_PARAMS)
		self._request("/api/method/myapp.typed")
		with self.assertRaises(PasskeyConfirmationRequired):
			release(**TYPED_RAW_PARAMS)
		self.assertEqual(frappe.local.response["payload_fingerprint"], begun["payload_fingerprint"])

	def test_float_bound_param_matches_a_grant_for_a_whole_number(self):
		from frappe.utils.typing_validations import validate_argument_types

		user = self._user()
		auth = self._enroll(user)
		sign_in(user)

		def release(amount: float):
			return "released"

		protected = validate_argument_types(
			confirm.passkey_protected(action="myapp.float", bind_params=["amount"])(release)
		)
		begun = self._begin("myapp.float", params={"amount": 250})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._request("/api/method/myapp.float", grant_header=token)
		self.assertEqual(protected(amount=250), "released")

	def test_canonical_form_pins_value_types(self):
		whole = session.payload_hash({"a": 250})
		self.assertEqual(session.payload_hash({"a": 250.0}), whole)
		self.assertEqual(session.payload_hash({"a": Decimal("250")}), whole)
		for other in ("250", 250.5, True, None):
			with self.subTest(other=other):
				self.assertNotEqual(session.payload_hash({"a": other}), whole)
		with self.assertRaises(frappe.ValidationError):
			session.payload_hash({"a": {1: "x", "1": "y"}})

	def test_a_decimal_binds_its_exact_value(self):
		above = 2**53 + 1
		self.assertEqual(session.payload_hash({"a": Decimal(above)}), session.payload_hash({"a": above}))
		self.assertNotEqual(session.payload_hash({"a": Decimal(above)}), session.payload_hash({"a": 2**53}))
		self.assertEqual(session.payload_hash({"a": Decimal("1e23")}), session.payload_hash({"a": 10**23}))
		fifteen_digits = (1234567890.12345, "1234567890.12345")
		for raw, typed in ((0.1, "0.1"), (19.99, "19.990"), fifteen_digits):
			with self.subTest(typed=typed):
				self.assertEqual(
					session.payload_hash({"a": Decimal(typed)}), session.payload_hash({"a": raw})
				)
		unheld_values = (
			"1e-400",
			"0.1000000000000000000001",
			"123456789.123456789",
			"0.1000000000000000055511151231257827021181583404541015625",  # 0.1's exact value
			"Infinity",
			"NaN",
			"1e400",
			"1e999999999",
		)
		for unheld in unheld_values:
			with self.subTest(unheld=unheld), self.assertRaises(frappe.ValidationError):
				session.payload_hash({"a": Decimal(unheld)})

	def test_a_whole_float_from_1e16_may_not_match_its_decimal(self):
		"""A whole number sent in float notation for a ``Decimal`` parameter meets the ``Decimal`` the
		cast makes from the float's text (``Decimal(str(f))``) when that text is the float's exact value,
		always below 1e16; above, not always."""
		for raw in (2.0**53 + 2, 1e21, 1e22):
			with self.subTest(raw=raw):
				typed = Decimal(str(raw))
				self.assertEqual(session.payload_hash({"a": typed}), session.payload_hash({"a": raw}))
		for raw in (2.0**60, 1e23):
			with self.subTest(raw=raw):
				typed = Decimal(str(raw))
				self.assertNotEqual(session.payload_hash({"a": typed}), session.payload_hash({"a": raw}))

	def test_a_decimal_grant_runs_only_its_own_value(self):
		from frappe.utils.typing_validations import validate_argument_types

		user = self._user()
		auth = self._enroll(user)
		sign_in(user)

		def pay(amount: Decimal):
			return amount

		protected = validate_argument_types(
			confirm.passkey_protected(action="myapp.decimal", bind_params=["amount"])(pay)
		)

		def pay_each(amounts: tuple[Decimal, ...]):
			return amounts

		protected_each = validate_argument_types(
			confirm.passkey_protected(action="myapp.decimal", bind_params=["amounts"])(pay_each)
		)
		sign_counts = itertools.count(1)

		def grant(**params):
			begun = self._begin("myapp.decimal", params=params)
			assertion = self._assert(auth, begun["options"], sign_count=next(sign_counts))
			token = self._verify(begun["state_id"], assertion)["grant"]
			self._request("/api/method/myapp.decimal", grant_header=token)

		neighbours = (
			(0, "1e-400", frappe.ValidationError),
			(2**53, 2**53 + 1, PasskeyConfirmationRequired),
			(0.1, "0.1000000000000000000001", frappe.ValidationError),
		)
		for amount, sent, refusal in neighbours:
			with self.subTest(sent=sent):
				grant(amount=amount)
				with self.assertRaises(refusal):
					protected(amount=sent)
		for amount, sent in (
			(2**53 + 1, 2**53 + 1),
			(0.1, 0.1),
			(19.99, 19.99),
			(19.99, "19.99"),
			(-19.99, -19.99),
		):
			with self.subTest(sent=sent):
				grant(amount=amount)
				self.assertEqual(protected(amount=sent), Decimal(str(sent)))
		grant(amounts=[0.1, 19.99])
		self.assertEqual(protected_each(amounts=[0.1, "19.99"]), (Decimal("0.1"), Decimal("19.99")))
		grant(amounts=[0.1])
		with self.assertRaises(frappe.ValidationError):
			protected_each(amounts=["0.1000000000000000000001"])

	def test_binding_the_kwargs_parameter_binds_the_whole_mapping(self):
		def pay(**kwargs):
			return kwargs

		self._assert_whole_mapping_is_bound(pay, "myapp.pay-mapping", {})

	def test_positional_only_name_collision_binds_the_whole_mapping(self):
		# ``context`` is positional-only, so a ``context=`` keyword lands in
		# ``**kwargs``; ``Signature.bind`` rejects that call before Python 3.14.
		def pay(context=None, /, **kwargs):
			return kwargs

		self._assert_whole_mapping_is_bound(pay, "myapp.pay-collision", {"context": 0})

	def _assert_whole_mapping_is_bound(self, fn, action, extra):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		pay = confirm.passkey_protected(action=action, bind_params=["kwargs"])(fn)

		fingerprints = {}
		for amount in (10, 999):
			self._request(f"/api/method/{action}")
			with self.assertRaises(PasskeyConfirmationRequired):
				pay(**extra, amount=amount)
			fingerprints[amount] = frappe.local.response.get("payload_fingerprint")
		self.assertEqual(fingerprints[10], session.payload_hash({"kwargs": {**extra, "amount": 10}}))
		self.assertNotEqual(fingerprints[10], fingerprints[999])

		def grant_for_amount_10(sign_count):
			begun = self._begin(action, payload_hash=fingerprints[10])
			assertion = self._assert(auth, begun["options"], sign_count=sign_count)
			return self._verify(begun["state_id"], assertion)["grant"]

		self._request(f"/api/method/{action}", grant_header=grant_for_amount_10(1))
		with self.assertRaises(PasskeyConfirmationRequired):
			pay(**extra, amount=999)
		self._request(f"/api/method/{action}", grant_header=grant_for_amount_10(2))
		self.assertEqual(pay(**extra, amount=10), {**extra, "amount": 10})

	def test_ambiguous_or_unbindable_call_is_refused_before_consume(self):
		user = self._user()
		sign_in(user)

		@confirm.passkey_protected(action="myapp.pay-ambiguous", bind_params=["context"])
		def pay(context=None, /, **kwargs):
			return context

		# ``context`` would bind to both the positional default and a ``**kwargs`` key.
		for call in (lambda: pay(context=5), lambda: pay(1, 2)):
			token = session.mint_action_grant(
				user, "myapp.pay-ambiguous", session.payload_hash({"context": None}), method="passkey"
			)
			self._request("/api/method/myapp.pay-ambiguous", grant_header=token)
			with self.assertRaises(PasskeyConfirmationRequired):
				call()
			self.assertIsNone(frappe.local.response.get("payload_fingerprint"))
			self.assertEqual(frappe.local.response.get("methods"), [])
			self.assertTrue(session.consume_action_grant(user, "myapp.pay-ambiguous", {"context": None}))

	def _grant_for(self, user, action, payload):
		token = session.mint_action_grant(user, action, session.payload_hash(payload), method="passkey")
		self._request(f"/api/method/{action}", grant_header=token)
		return token

	def _assert_refused_unbindable(self, call):
		with self.assertRaises(PasskeyConfirmationRequired):
			call()
		self.assertIsNone(frappe.local.response.get("payload_fingerprint"))
		self.assertEqual(frappe.local.response.get("methods"), [])

	def test_absent_kwargs_key_and_explicit_none_do_not_share_a_grant(self):
		user = self._user()
		sign_in(user)
		action = "myapp.pay-presence"

		@confirm.passkey_protected(action=action, bind_params=["amount"])
		def pay(**kwargs):
			return kwargs.get("amount", 10)

		self._grant_for(user, action, {})
		with self.assertRaises(PasskeyConfirmationRequired):
			pay(amount=None)
		self.assertEqual(
			frappe.local.response.get("payload_fingerprint"), session.payload_hash({"amount": None})
		)

		self._grant_for(user, action, {"amount": None})
		with self.assertRaises(PasskeyConfirmationRequired):
			pay()
		self.assertEqual(frappe.local.response.get("payload_fingerprint"), session.payload_hash({}))

		self._grant_for(user, action, {})
		self.assertEqual(pay(), 10)
		self._grant_for(user, action, {"amount": None})
		self.assertIsNone(pay(amount=None))

	def test_variadic_name_passed_as_a_keyword_is_refused_before_consume(self):
		user = self._user()
		sign_in(user)
		action = "myapp.pay-variadic"

		@confirm.passkey_protected(action=action, bind_params=["args", "kwargs"])
		def pay(*args, **kwargs):
			return args, kwargs

		# ``args=10`` / ``kwargs=10`` land in the mapping, so the declared name means two values.
		for call in (lambda: pay(args=10), lambda: pay(kwargs=10)):
			self._grant_for(user, action, {"args": (), "kwargs": {}})
			self._assert_refused_unbindable(call)
			self.assertTrue(session.consume_action_grant(user, action, {"args": (), "kwargs": {}}))

	def test_call_missing_a_required_argument_leaves_the_grant_usable(self):
		user = self._user()
		sign_in(user)
		action = "myapp.pay-kwonly"

		@confirm.passkey_protected(action=action, bind_params=["amount"])
		def pay(*, amount):
			return amount

		self._grant_for(user, action, {"amount": None})
		self._assert_refused_unbindable(pay)
		self.assertIsNone(pay(amount=None))  # the same grant still authorizes a valid call
		with self.assertRaises(PasskeyConfirmationRequired):
			pay(amount=None)  # ...exactly once

	def test_unbindable_call_is_refused_before_consume_without_bind_params(self):
		user = self._user()
		sign_in(user)
		action = "myapp.ship-unbound"

		@confirm.passkey_protected(action=action)
		def ship(order):
			return order

		self._grant_for(user, action, {})
		for call in (ship, lambda: ship(order="ORD-1", carrier="x"), lambda: ship("ORD-1", "ORD-2")):
			self._assert_refused_unbindable(call)
		self.assertEqual(ship(order="ORD-1"), "ORD-1")

	def test_passkey_protected_succeeds_and_consumes_grant(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)

		@confirm.passkey_protected(action="myapp.ship", bind_params=["order"])
		def ship(order=None):
			return {"shipped": order}

		begun = self._begin("myapp.ship", params={"order": "ORD-9"})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]

		self._request("/api/method/myapp.ship", grant_header=token)
		self.assertEqual(ship(order="ORD-9")["shipped"], "ORD-9")

		# a second call needs a fresh ceremony — the grant was consumed
		self._request("/api/method/myapp.ship", grant_header=token)
		with self.assertRaisesRegex(PasskeyConfirmationRequired, "Confirm it's you to continue."):
			ship(order="ORD-9")

	def test_failed_protected_action_still_spends_its_grant(self):
		"""One gesture is one attempt: the grant is consumed before the protected function
		runs, so an action that raises cannot be retried on the same grant."""
		user = self._user()
		sign_in(user)
		action = "myapp.ship-fails"
		calls = []

		@confirm.passkey_protected(action=action, bind_params=["order"])
		def ship(order):
			calls.append(order)
			raise frappe.ValidationError("Carrier unavailable")

		token = self._grant_for(user, action, {"order": "ORD-1"})
		with self.assertRaisesRegex(frappe.ValidationError, "Carrier unavailable"):
			ship(order="ORD-1")
		self._request(f"/api/method/{action}", grant_header=token)
		with self.assertRaises(PasskeyConfirmationRequired):
			ship(order="ORD-1")
		self.assertEqual(calls, ["ORD-1"])

	def test_a_grant_sent_as_a_form_value_is_not_accepted(self):
		"""The grant is a bearer token read from the X-Passkey-Grant header only: as a form or
		query value it would reach a protected method's arguments and access logs."""
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)

		@confirm.passkey_protected(action="myapp.ship", bind_params=["order"])
		def ship(order=None):
			return {"shipped": order}

		begun = self._begin("myapp.ship", params={"order": "ORD-9"})
		token = self._verify(begun["state_id"], self._assert(auth, begun["options"]))["grant"]
		self._request("/api/method/myapp.ship")
		frappe.local.form_dict["_passkey_grant"] = token
		with self.assertRaises(PasskeyConfirmationRequired):
			ship(order="ORD-9")

	# ======================================================================
	# reauth_password reconciliation (improvisation 1)
	# ======================================================================

	def _reauth(self, pwd, *, action=None, payload_fingerprint=None):
		self._request("/api/method/passkeys.confirm.reauth_password")
		return confirm.reauth_password(pwd, action=action, payload_fingerprint=payload_fingerprint)

	def test_wrong_reauth_password_keeps_the_session_and_a_retry_succeeds(self):
		user = self._user(with_password=True)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		with self.assertRaises(CeremonyFailed) as ctx:
			self._reauth("not-" + PWD)
		self.assertFalse(is_signed_out_by_frappe(ctx.exception))
		# control: the same handler signs out on the bare class
		self.assertTrue(is_signed_out_by_frappe(frappe.AuthenticationError()))
		self.assertTrue(self._reauth(PWD).get("seeded"))
		self.assertTrue(session.has_management_sudo(user))

	def test_reauth_no_action_seeds_sudo_window(self):
		user = self._user(with_password=True)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		out = self._reauth(PWD)
		self.assertTrue(out.get("seeded"))
		self.assertTrue(session.has_management_sudo(user))

	def test_protected_action_requires_a_passkey_by_default(self):
		user = self._user(with_password=True)
		sign_in(user)
		calls = []

		@confirm.passkey_protected(action="myapp.default-assurance", bind_params=["amount"])
		def pay(amount=None):
			calls.append(amount)

		fingerprint = session.payload_hash({"amount": 50})
		self.assertNotIn("password", self._begin("myapp.default-assurance", params={"amount": 50})["methods"])
		with self.assertRaises(CeremonyFailed):
			self._reauth(PWD, action="myapp.default-assurance", payload_fingerprint=fingerprint)
		token = session.mint_action_grant(user, "myapp.default-assurance", fingerprint, method="password")
		self._request("/api/method/myapp.default-assurance", grant_header=token)
		with self.assertRaises(PasskeyConfirmationRequired):
			pay(amount=50)
		self.assertEqual(calls, [])

	def test_reauth_with_action_mints_password_grant_for_that_action_only(self):
		user = self._user(with_password=True)
		sign_in(user)

		@confirm.passkey_protected(
			action="myapp.refund", bind_params=["amount"], allow_password_fallback=True
		)
		def refund(amount=None):
			return {"refunded": amount}

		fp = session.payload_hash({"amount": 50})
		token = self._reauth(PWD, action="myapp.refund", payload_fingerprint=fp)["grant"]

		# authorizes myapp.refund with the bound payload...
		self._request("/api/method/myapp.refund", grant_header=token)
		self.assertEqual(refund(amount=50)["refunded"], 50)

		# ...but NOT a different action (mint a fresh one; the first was consumed)
		token2 = self._reauth(PWD, action="myapp.refund", payload_fingerprint=fp)["grant"]
		self._attach_grant(token2)
		self.assertFalse(session.consume_action_grant(user, "myapp.other", {"amount": 50}))

	# ======================================================================
	# fix (a): a completed passkeys.manage confirmation seeds the full-sudo
	# window — the sudo-gated management
	# endpoints check the window, not the grant, so the confirm→retry dance would
	# re-fail without this. Both doors, plus the scoping guard.
	# ======================================================================

	def test_manage_confirmation_passkey_door_seeds_sudo_window(self):
		user = self._user()
		auth = self._enroll(user)  # _enroll leaves a password-seeded window
		sign_in(user)
		state.clear_sudo_window(self.sid)  # go cold
		self.assertFalse(session.has_management_sudo(user))
		begun = self._begin(session.MANAGE_ACTION)
		out = self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True))
		self.assertIn("grant", out)
		self.assertTrue(session.has_management_sudo(user))  # re-seeded

	def test_manage_confirmation_password_door_seeds_sudo_window(self):
		user = self._user(with_password=True)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		self.assertFalse(session.has_management_sudo(user))
		out = self._reauth(PWD, action=session.MANAGE_ACTION, payload_fingerprint=session.payload_hash({}))
		self.assertIn("grant", out)
		self.assertTrue(session.has_management_sudo(user))

	def test_non_manage_confirmation_never_seeds_a_management_window(self):
		# scoping: a third-party action confirmation must NOT mint management sudo.
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		begun = self._begin("myapp.release_payment", params={"payment_id": "PAY-1"})
		self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True))
		self.assertFalse(session.has_management_sudo(user))

	def test_reauth_wrong_password_refused_and_tracked(self):
		user = self._user(with_password=True)
		sign_in(user)
		self.addCleanup(state.clear_password_failures, user)
		with self.assertRaises(frappe.AuthenticationError):
			self._reauth("wrong-password")
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 1)

		self._reauth(PWD)
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 0)

	def test_reauth_refuses_password_grant_for_passkey_only_action(self):
		# reauth_password will not mint a password grant for an action whose
		# policy is allow_password_fallback=False (set_passkey_only_login).
		user = self._user(with_password=True)
		sign_in(user)
		with self.assertRaises(frappe.AuthenticationError):
			self._reauth(
				PWD,
				action=session.SET_PASSKEY_ONLY_ACTION,
				payload_fingerprint=session.payload_hash({"enabled": True}),
			)

	def test_f19_password_grant_can_never_satisfy_set_passkey_only(self):
		# even a hand-crafted password-method grant bound perfectly to the action
		# is refused by the strict consumer (method must be "passkey").
		user = self._user(with_password=True)
		sign_in(user)
		token = frappe.generate_hash()
		state.store_grant(
			hashlib.sha256(token.encode()).hexdigest(),
			{
				"v": 1,
				"user": user,
				"sid_hash": state.sid_hash(self.sid),
				"action": session.SET_PASSKEY_ONLY_ACTION,
				"method": "password",
				"payload_hash": session.payload_hash({"enabled": True}),
			},
		)
		self._request("/api/method/x")
		present_grant(token)
		self.assertFalse(
			session.consume_passkey_grant(user, session.SET_PASSKEY_ONLY_ACTION, {"enabled": True})
		)

	def test_impersonated_session_cannot_confirm_or_reauth(self):
		# Even knowing (or having reset) the user's password, an impersonated session never
		# gets a grant or a full sudo window, and spends none of the user's budgets.
		user = self._user(with_password=True)
		auth = self._enroll(user)
		sign_in(user)
		state.clear_sudo_window(self.sid)
		begun = self._begin(session.MANAGE_ACTION)
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		self.addCleanup(state.clear_password_failures, user)
		calls = {
			"begin_confirmation": lambda: self._begin(session.MANAGE_ACTION),
			"verify_confirmation": lambda: self._verify(
				begun["state_id"], self._assert(auth, begun["options"], uv=True)
			),
			"reauth_password": lambda: self._reauth(PWD),
		}
		for endpoint, call in calls.items():
			counter = f"{state.RATE_LIMIT_PREFIX}{endpoint}:{user}"
			self.addCleanup(state.clear_counter, counter)
			spent = state.get_counter(counter)
			with self.subTest(endpoint=endpoint):
				with self.assertRaises(ImpersonatedSessionRefused):
					call()
				self.assertEqual(state.get_counter(counter), spent)

		@confirm.passkey_protected(action="myapp.impersonated", allow_sudo_window=True)
		def protected():
			self.fail("An impersonated session must not run a protected action")

		self._request("/api/method/myapp.impersonated")
		with self.assertRaises(ImpersonatedSessionRefused):
			protected()
		self.assertFalse(session.has_management_sudo(user))
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 0)

		# The same session, no longer impersonated, completes the unspent ceremony.
		frappe.session.data.pop("impersonated_by")
		self.assertIn("grant", self._verify(begun["state_id"], self._assert(auth, begun["options"], uv=True)))
		self.assertTrue(session.has_management_sudo(user))

	def test_begin_confirmation_offers_no_password_for_passkey_only_action(self):
		user = self._user()
		self._enroll(user)
		sign_in(user)
		begun = self._begin(session.SET_PASSKEY_ONLY_ACTION, params={"enabled": True})
		self.assertIn("passkey", begun["methods"])
		self.assertNotIn("password", begun["methods"])  # never a password door
		self.assertNotIn("sudo", begun["methods"])

	def test_begin_confirmation_hides_password_when_reauth_refuses_it(self):
		user = self._user(with_password=True)
		self._enroll(user, seed="password-method-eligibility")
		sign_in(user)
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)
		begun = self._begin(session.MANAGE_ACTION, params={})
		self.assertIn("passkey", begun["methods"])
		self.assertNotIn("password", begun["methods"])
		with self.assertRaises(frappe.AuthenticationError):
			self._reauth(
				PWD,
				action=session.MANAGE_ACTION,
				payload_fingerprint=begun["payload_fingerprint"],
			)

	# ======================================================================
	# the confirm assertion options carry a wire timeout equal to
	# THIS ceremony's server-side TTL, not the engine's 300 s default
	# ======================================================================

	def test_begin_confirmation_wire_timeout_matches_ceremony_ttl(self):
		"""begin_confirmation's assertion options carry a browser wire
		timeout equal to the server-side ceremony TTL (state.CONFIRM_CEREMONY_TTL =
		180 s), NOT the engine's 300 s default — otherwise a slow hybrid cross-device
		confirmation (3-5 min) clears the browser gesture only to fail server-side on
		the already-expired ceremony. Login/registration ceremonies keep the 300 s
		default because their store_ceremony TTL is the matching 300 s CEREMONY_TTL."""
		user = self._user()
		self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.act", params={"x": 1})
		self.assertEqual(begun["options"]["timeout"], 180000)
		self.assertEqual(begun["options"]["timeout"], state.CONFIRM_CEREMONY_TTL * 1000)

	# ======================================================================
	# grant user-binding is independent of sid-binding (record.user == user)
	# ======================================================================

	def test_grant_wrong_user_same_sid_is_refused(self):
		"""Session consume path (record.user == user): a grant forged for user A
		cannot be consumed as user B even on the SAME sid — the user binding is not a
		by-product of the sid binding. Positive control: the same shape consumed as A
		on that identical sid succeeds, isolating the refusal to the user check."""
		user_a = self._user()
		user_b = self._user()
		sign_in(user_a)
		self._request("/api/method/x")
		sid = self.sid  # the one live sid both the grants and the consumes see

		def _seed(owner):
			token = frappe.generate_hash()
			state.store_grant(
				hashlib.sha256(token.encode()).hexdigest(),
				{
					"v": 1,
					"user": owner,
					"sid_hash": state.sid_hash(sid),
					"action": "myapp.act",
					"method": "passkey",
					"payload_hash": session.payload_hash({"x": 1}),
				},
			)
			return token

		# forged for user_a, consumed as user_b on the SAME sid → refused (user binding)
		self._attach_grant(_seed(user_a))
		self.assertFalse(session.consume_action_grant(user_b, "myapp.act", {"x": 1}))
		# positive control: the identical grant on that identical sid consumes True for
		# its real owner — proving it was the user binding, not the sid, that refused B.
		self._attach_grant(_seed(user_a))
		self.assertTrue(session.consume_action_grant(user_a, "myapp.act", {"x": 1}))

	# ======================================================================
	# A matched grant whose method the policy rejects is BURNED,
	# not merely refused (session.consume_action_grant)
	# ======================================================================

	def test_password_grant_burned_on_method_mismatch(self):
		"""session.consume_action_grant: a password-method grant that
		matches action+payload but whose method the action policy rejects
		(allow_password_fallback=False) is BURNED on the refused consume — the single-
		use consume runs before the policy check (one gesture = one attempt). Proven by
		a second consume of the same token failing even with allow_password_fallback=
		True (which would accept a LIVE password grant) — the token is gone."""
		user = self._user()
		sign_in(user)
		self._request("/api/method/x")
		token = frappe.generate_hash()
		state.store_grant(
			hashlib.sha256(token.encode()).hexdigest(),
			{
				"v": 1,
				"user": user,
				"sid_hash": state.sid_hash(self.sid),
				"action": "myapp.refund",
				"method": "password",
				"payload_hash": session.payload_hash({"amount": 50}),
			},
		)
		# matched action+payload+method=password, but the policy forbids a password
		# grant here → refused AND burned (consume ran before the policy check).
		self._attach_grant(token)
		self.assertFalse(
			session.consume_action_grant(user, "myapp.refund", {"amount": 50}, allow_password_fallback=False)
		)
		# the token is gone: a retry that WOULD have accepted a live password grant
		# (allow_password_fallback=True) still fails — burn, not a mere policy refusal.
		self._attach_grant(token)
		self.assertFalse(
			session.consume_action_grant(user, "myapp.refund", {"amount": 50}, allow_password_fallback=True)
		)

	# ======================================================================
	# reauth_password consults the per-user password-oracle throttle
	# ======================================================================

	def test_reauth_password_refuses_when_password_throttled(self):
		"""confirm.reauth_password: the endpoint checks the per-user
		password-oracle throttle before touching the password. With the failure counter
		already at the limit, a reauth attempt is refused THROTTLED — even with the
		CORRECT password, never a password-oracle read. (test_state pins the counter's
		climb; this pins endpoint enforcement.)"""
		user = self._user(with_password=True)
		sign_in(user)
		self.addCleanup(state.clear_password_failures, user)
		for _ in range(state.PASSWORD_FAILURE_LIMIT):
			state.claim_password_attempt(user)
		self.assertEqual(
			state.get_counter(state.PASSWORD_FAILURE_PREFIX + user),
			state.PASSWORD_FAILURE_LIMIT,
		)

		with self.assertRaises(frappe.AuthenticationError) as ctx:
			self._reauth(PWD)  # the CORRECT password — still refused because throttled
		self.assertIn("Too many attempts", str(ctx.exception))

	def test_reauth_password_allows_limit_then_throttles_limit_plus_one(self):
		user = self._user(with_password=True)
		sign_in(user)
		self.addCleanup(state.clear_password_failures, user)
		for _ in range(state.PASSWORD_FAILURE_LIMIT - 1):
			state.claim_password_attempt(user)

		with self.assertRaisesRegex(frappe.AuthenticationError, "password didn't match"):
			self._reauth("wrong-password")
		self.assertEqual(
			state.get_counter(state.PASSWORD_FAILURE_PREFIX + user),
			state.PASSWORD_FAILURE_LIMIT,
		)

		with self.assertRaisesRegex(frappe.AuthenticationError, "Too many attempts"):
			self._reauth(PWD)

	def test_reauth_refusal_carries_its_reason_to_the_client(self):
		"""Frappe puts only ``exc_type`` on the wire for a raise; the reason reaches the
		client in ``_server_messages``, which only a throw fills."""
		user = self._user(with_password=True)
		sign_in(user)
		self.addCleanup(state.clear_password_failures, user)

		def refusal(pwd, **kwargs):
			with (
				patch.object(frappe.local, "message_log", []),
				patch.dict(frappe.flags, {"mute_messages": False}),
			):
				with self.assertRaises(CeremonyFailed):
					self._reauth(pwd, **kwargs)
				return [message.message for message in frappe.local.message_log]

		self.assertEqual(refusal("wrong-password"), ["That password didn't match — try again."])
		passkey_only = {
			"action": session.SET_PASSKEY_ONLY_ACTION,
			"payload_fingerprint": session.payload_hash({"enabled": True}),
		}
		self.assertEqual(
			refusal(PWD, **passkey_only), ["This action requires a passkey — a password can't confirm it."]
		)
		for _ in range(state.PASSWORD_FAILURE_LIMIT):
			state.claim_password_attempt(user)
		self.assertEqual(refusal(PWD), ["Too many attempts. Please try again later."])

		self._enroll(user, seed="reauth-refusal-reason")
		sign_in(user)
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)
		self.assertEqual(
			refusal(PWD),
			["Use your passkey to confirm — password re-authentication is disabled for this account."],
		)

	def test_rp_change_refuses_grant_after_assertion(self):
		user = self._user()
		auth = self._enroll(user)
		sign_in(user)
		begun = self._begin("myapp.release_payment", params={"payment_id": "PAY-1"})
		credential = self._assert(auth, begun["options"], uv=True)
		# Straight to the database, cache untouched: the grant re-reads the RP from there.
		frappe.db.set_single_value("Passkey Settings", "passkey_rp_id", "changed.example.com")
		with patch.object(session, "mint_action_grant") as mint, self.assertRaises(CeremonyExpired):
			self._verify(begun["state_id"], credential)
		mint.assert_not_called()

	def test_stale_only_methods_allow_password_reauth(self):
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)
		user = self._user(with_password=True)
		self._enroll(user)
		frappe.db.set_value("WebAuthn Credential", {"user": user}, "rp_id", "old.example.com")
		sign_in(user)
		begun = self._begin(session.MANAGE_ACTION)
		self.assertNotIn("passkey", begun["methods"])
		self.assertIn("password", begun["methods"])
		self._reauth(PWD)
		self.assertEqual(session.get_window(user)["seeded_by"], "reauth")


def _raw_value(key: bytes) -> bytes:
	"""A ``passkeys:*`` key's stored bytes: strings (the state store) and hashes (the
	ended-session marks), read past RedisWrapper's key-making and unpickling."""
	kind = frappe.cache.type(key)
	if kind == b"hash":
		return b" ".join(
			field + b"=" + value for field, value in redis.Redis.hgetall(frappe.cache, key).items()
		)
	return (frappe.cache.get(key) or b"") if kind == b"string" else b""


class ReauthUnderDisableUserPassTest(PinnedSiteRp, IntegrationTestCase):
	"""With site ``disable_user_pass_login`` on, a password can
	no longer re-auth for management once the user holds ≥1 passkey."""

	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.set_user, "Administrator")
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=1)

	def _user(self) -> str:
		return make_user(self)

	def test_reauth_password_refused_for_a_passkey_holder(self):
		user = self._user()
		make_credential(user)
		sign_in(user)
		with self.assertRaises(frappe.AuthenticationError):
			confirm.reauth_password(PWD)


class ReauthUnderPasskeyOnlyTest(PinnedSiteRp, IntegrationTestCase):
	"""With Passkey-only sign-in on, the password no longer signs the account in, so it can't
	re-authenticate or confirm either while the account has a usable passkey."""

	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.set_user, "Administrator")
		arrange_mode_floor(self)
		arrange_settings(self, doctype="System Settings", disable_user_pass_login=0)

	def test_reauth_password_is_refused_before_the_password_is_checked(self):
		user = make_user(self, password=PWD)
		make_credential(user)
		make_handle(user, passkey_only_login=1)
		sign_in(user)
		self.assertFalse(confirm._password_reauth_allowed(user))
		with self.assertRaises(CeremonyFailed) as refused:
			confirm.reauth_password(PWD)
		self.assertIn("password re-authentication is disabled", str(refused.exception))
		self.assertEqual(state.get_counter(state.PASSWORD_FAILURE_PREFIX + user), 0)
		self.assertIsNone(state.get_sudo_window(frappe.session.sid))

	def test_begin_confirmation_stops_offering_the_password_with_the_flag_on(self):
		user = make_user(self, password=PWD)
		make_credential(user)
		handle = make_handle(user)
		sign_in(user)
		self.assertIn("password", confirm.begin_confirmation(session.MANAGE_ACTION)["methods"])
		handle.passkey_only_login = 1
		handle.save(ignore_permissions=True)
		methods = confirm.begin_confirmation(session.MANAGE_ACTION)["methods"]
		self.assertIn("passkey", methods)
		self.assertNotIn("password", methods)

	def test_administrator_still_reauthenticates_with_the_password(self):
		"""The switch doesn't cover Administrator at sign-in, so not here either."""
		from frappe.query_builder import Table
		from frappe.utils.password import update_password

		auth = Table("__Auth")
		row = (auth.doctype == "User") & (auth.name == "Administrator") & (auth.fieldname == "password")
		stored = frappe.qb.from_(auth).select(auth.password).where(row).run()
		self.addCleanup(lambda: frappe.qb.update(auth).set(auth.password, stored[0][0]).where(row).run())
		update_password("Administrator", PWD)
		credential = make_credential("Administrator")
		make_handle("Administrator", passkey_only_login=1)
		# Raw deletes: the last-passkey guard would refuse removing a passkey-only user's only one.
		self.addCleanup(frappe.db.delete, "WebAuthn Credential", {"name": credential.name})
		self.addCleanup(frappe.db.delete, "WebAuthn User Handle", {"user": "Administrator"})
		sign_in("Administrator")
		self.assertIn("password", confirm.begin_confirmation(session.MANAGE_ACTION)["methods"])
		self.assertEqual(confirm.reauth_password(PWD), {"seeded": True})

	def test_reauth_password_works_with_the_flag_off_or_no_usable_passkey(self):
		user = make_user(self, password=PWD)
		credential = make_credential(user)
		handle = make_handle(user)
		sign_in(user)
		self.assertEqual(confirm.reauth_password(PWD), {"seeded": True})
		handle.passkey_only_login = 1
		handle.save(ignore_permissions=True)
		frappe.db.set_value(credential.doctype, credential.name, "rp_id", "stale.example.org")
		self.assertTrue(confirm._password_reauth_allowed(user))  # the veto pauses with no usable key
