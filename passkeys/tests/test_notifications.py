# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Credential-change and password-fallback emails, and the risk-event telemetry
(``notifications.py``)."""

import base64
import hashlib
import secrets
import types
from unittest.mock import patch

import frappe
from frappe.client import insert
from frappe.core.doctype.deleted_document.deleted_document import restore

from passkeys import ceremony, notifications, state
from passkeys.api import credentials
from passkeys.tests.compat import (
	IntegrationTestCase,
	PinnedSiteRp,
	activity_log_count,
	arrange_settings,
)
from passkeys.tests.factories import make_credential, make_handle, make_user, sign_in


class NotificationTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.addCleanup(frappe.set_user, "Administrator")
		arrange_settings(self, passkey_notify_on_change=1, passkey_notify_password_fallback=1)
		self.sent = []
		self._orig_sendmail = frappe.sendmail
		frappe.sendmail = lambda **kw: self.sent.append(kw)
		self.addCleanup(setattr, frappe, "sendmail", self._orig_sendmail)

	def _user(self) -> str:
		return make_user(self)

	def _subjects(self):
		return " ".join(m["subject"].lower() for m in self.sent)

	def _open_at(self, host_name):
		self.addCleanup(setattr, frappe.conf, "host_name", frappe.conf.get("host_name"))
		frappe.conf.host_name = host_name

	def test_added_email_sent_when_knob_on(self):
		user = self._user()
		self._open_at("https://erp.example.com")
		notifications.notify_credential_added(user, "Phone", ip="203.0.113.7")
		self.assertEqual(len(self.sent), 1)
		self.assertIn(user, self.sent[0]["recipients"])
		self.assertIn("added", self.sent[0]["subject"].lower())
		self.assertEqual(
			self.sent[0]["message"],
			"A new passkey “Phone” was just added to your account on erp.example.com (from IP 203.0.113.7)."
			" If this wasn't you, remove it on your My Passkeys page"
			' (<a href="https://erp.example.com/passkeys">https://erp.example.com/passkeys</a>)'
			" and change your password immediately.",
		)

	def test_conditional_create_added_email_says_the_browser_saved_it(self):
		user = self._user()
		self._open_at("https://erp.example.com")
		notifications.notify_credential_added(user, "Phone", ip="203.0.113.7", is_conditional_create=True)
		self.assertIn("added", self.sent[0]["subject"].lower())
		self.assertEqual(
			self.sent[0]["message"],
			"Your browser saved a passkey “Phone” for your account on erp.example.com (from IP 203.0.113.7)"
			" after you signed in with your password. Next time you can sign in with it. If you"
			" didn't just sign in, remove it on your My Passkeys page"
			' (<a href="https://erp.example.com/passkeys">https://erp.example.com/passkeys</a>)'
			" and change your password.",
		)

	def test_change_emails_name_the_passkeys_page_in_words_without_host_name(self):
		user = self._user()
		self._open_at(None)
		site = frappe.local.site
		# Never a link built from the request's Host header.
		with patch("frappe.utils.data.get_host_name_from_request", return_value="attacker.example"):
			notifications.notify_credential_added(user, "Phone", ip="203.0.113.7")
			notifications.notify_credential_added(user, "Phone", is_conditional_create=True)
			notifications.notify_credential_flagged(user, "Phone", "sign_count_regression")
		self.assertEqual(
			[mail["message"] for mail in self.sent],
			[
				f"A new passkey “Phone” was just added to your account on {site} (from IP 203.0.113.7)."
				" If this wasn't you, remove it on your My Passkeys page and change your password"
				" immediately.",
				f"Your browser saved a passkey “Phone” for your account on {site} after you signed in"
				" with your password. Next time you can sign in with it. If you didn't just sign"
				" in, remove it on your My Passkeys page and change your password.",
				f"Your passkey “Phone” was flagged after a sign-in on {site}: it may have been copied."
				" If you don't recognize a recent sign-in, remove this passkey on your My Passkeys page"
				" and contact your administrator.",
			],
		)

	def test_passkey_only_sign_in_changes_email_the_owner_both_ways(self):
		"""Turning it on locks the password out; turning it off lets it back in. Either can be the
		last step of a takeover, so the owner hears of both, whoever made it (here a System Manager
		on the User record, through frappe.client.set_value as its button does)."""
		from frappe.client import set_value

		arrange_settings(self, login_with_passkey=1)
		user = self._user()
		make_credential(user)
		handle = make_handle(user)
		self._open_at("https://erp.example.com")
		for value, event, subject, body in (
			(
				1,
				"passkeys:passkey_only_set",
				"Passkey-only sign-in was turned on for your account",
				"Passkey-only sign-in was turned on for your account on erp.example.com: your password"
				" alone no longer signs you in there. If this wasn't you, contact your administrator.",
			),
			(
				0,
				"passkeys:passkey_only_cleared",
				"Passkey-only sign-in was turned off for your account",
				"Passkey-only sign-in was turned off for your account on erp.example.com: your password"
				" signs you in there again. If this wasn't you, change your password and contact your"
				" administrator.",
			),
		):
			with self.subTest(value=value):
				self.sent.clear()
				filters = {"content": event, "user": user, "owner": frappe.session.user}
				before = activity_log_count(filters)
				set_value("WebAuthn User Handle", handle.name, "passkey_only_login", value)
				self.assertEqual(activity_log_count(filters), before + 1)
				self.assertEqual(
					[(m["recipients"], m["subject"], m["message"]) for m in self.sent],
					[([user], subject, body)],
				)

	def test_re_enabling_a_passkey_emails_the_owner(self):
		"""A disabled passkey (a lost device, say) working again is as worth knowing as its disable."""
		from frappe.client import set_value

		user = self._user()
		make_credential(user)
		credential = make_credential(user, label="Old phone", enabled=0)
		self._open_at("https://erp.example.com")
		filters = {"content": "passkeys:passkey_enabled", "user": user}
		before = activity_log_count(filters)
		set_value("WebAuthn Credential", credential.name, "enabled", 1)
		self.assertEqual(activity_log_count(filters), before + 1)
		self.assertEqual(
			[(m["recipients"], m["subject"], m["message"]) for m in self.sent],
			[
				(
					[user],
					"A passkey on your account was enabled again",
					"The passkey “Old phone” on your account was enabled again by an administrator on"
					" erp.example.com, so it signs in there again. If you didn't expect this, contact your"
					" administrator.",
				)
			],
		)
		self.sent.clear()
		set_value("WebAuthn Credential", credential.name, "label", "Older phone")  # no change to enabled
		self.assertEqual(self.sent, [])

	def _delete_then_restore(self, credential) -> frappe._dict | None:
		"""Delete the passkey, then restore it from Deleted Document as Administrator; only the
		restore's mail is kept. The restored row, under its new name."""
		frappe.delete_doc("WebAuthn Credential", credential.name, ignore_permissions=True)
		deleted = frappe.db.get_value(
			"Deleted Document", {"deleted_doctype": "WebAuthn Credential", "deleted_name": credential.name}
		)
		self.sent.clear()
		restore(deleted)
		return frappe.db.get_value(
			"WebAuthn Credential",
			{"credential_id_sha256": credential.credential_id_sha256},
			["name", "enabled"],
			as_dict=True,
		)

	def _notices(self, user: str) -> list[int]:
		"""The owner's passkey_enabled and passkey_added Activity Log rows."""
		return [
			activity_log_count({"content": f"passkeys:{event}", "user": user})
			for event in ("passkey_enabled", "passkey_added")
		]

	def test_a_restored_passkey_tells_its_owner(self):
		user = self._user()
		make_credential(user)
		credential = make_credential(user, label="Old phone")
		self._open_at("https://erp.example.com")
		self.assertEqual(self._delete_then_restore(credential).enabled, 1)
		self.assertEqual(self._notices(user), [1, 0])
		self.assertEqual(
			[(m["recipients"], m["subject"]) for m in self.sent],
			[([user], "A passkey on your account was enabled again")],
		)

	def test_a_restored_disabled_passkey_tells_nobody(self):
		user = self._user()
		credential = make_credential(user, enabled=0)
		self.assertEqual(self._delete_then_restore(credential).enabled, 0)
		self.assertEqual(self._notices(user), [0, 0])
		self.assertEqual(self.sent, [])

	def test_a_passkey_inserted_through_rest_tells_its_owner(self):
		user = self._user()
		raw_id = secrets.token_bytes(32)
		insert(
			{
				"doctype": "WebAuthn Credential",
				"user": user,
				"label": "Desk key",
				"rp_id": "example.com",
				"credential_id": base64.urlsafe_b64encode(raw_id).rstrip(b"=").decode(),
				"credential_id_sha256": hashlib.sha256(raw_id).hexdigest(),
				"public_key": base64.urlsafe_b64encode(secrets.token_bytes(77)).rstrip(b"=").decode(),
			}
		)
		self.assertEqual(self._notices(user), [0, 1])
		self.assertEqual(
			[(m["recipients"], m["subject"]) for m in self.sent],
			[([user], "A passkey was added to your account")],
		)

	def test_the_apps_own_inserts_add_no_second_notice(self):
		"""Registration sends its own notice; the import and these fixtures send none."""
		user = self._user()
		make_credential(user)
		self.assertEqual(self._notices(user), [0, 0])
		self.assertEqual(self.sent, [])

	def test_added_email_escapes_the_ip(self):
		for is_conditional_create in (False, True):
			notifications.notify_credential_added(
				self._user(),
				"Phone",
				ip='<div style="display:none">',
				is_conditional_create=is_conditional_create,
			)
			self.assertIn("(from IP &lt;div style=&quot;display:none&quot;&gt;)", self.sent[-1]["message"])
			self.assertNotIn("<div", self.sent[-1]["message"])

	def test_no_email_when_notify_knob_off_but_activity_still_logged(self):
		user = self._user()
		arrange_settings(self, passkey_notify_on_change=0)
		before = activity_log_count({"user": user})
		notifications.notify_credential_added(user, "Phone")
		self.assertEqual(self.sent, [])
		self.assertEqual(activity_log_count({"user": user}), before + 1)

	def test_removed_email_on_endpoint_delete(self):
		user = self._user()
		self._open_at("https://erp.example.com")
		make_credential(user)
		drop = make_credential(user)
		sign_in(user)
		state.set_sudo_window(frappe.session.sid, {"v": 1, "user": user, "seeded_by": "password"}, 600)
		self.addCleanup(state.clear_sudo_window, frappe.session.sid)
		self.sent.clear()
		credentials.delete_credential(drop.name)
		self.assertIn("removed", self._subjects())
		self.assertEqual(
			self.sent[0]["message"],
			"The passkey “Test Passkey” was removed from your account on erp.example.com and no longer"
			" works there. If your phone, computer or password manager still lists it, delete it there"
			" too. If you didn't expect this, contact your administrator.",
		)

	def test_change_emails_escape_the_label(self):
		user, label = self._user(), "Desk & <spare>"
		notifications.notify_credential_added(user, label)
		notifications.notify_credential_added(user, label, is_conditional_create=True)
		notifications.notify_credential_removed(user, label, by_owner=True)
		notifications.notify_credential_disabled(user, label)
		notifications.notify_credential_flagged(user, label, "sign_count_regression")
		self.assertEqual(len(self.sent), 5)
		for mail in self.sent:
			self.assertIn("Desk &amp; &lt;spare&gt;", mail["message"])
			self.assertNotIn("<spare>", mail["message"])

	def test_change_emails_name_the_address_users_open(self):
		user = self._user()
		self._open_at("https://erp.example.com")
		notifications.notify_credential_disabled(user, "Phone")
		self.assertIn(" on erp.example.com.", self.sent[-1]["message"])
		# Without host_name, the site name; never the request's Host header.
		frappe.conf.host_name = None
		with patch("frappe.utils.data.get_host_name_from_request", return_value="attacker.example"):
			notifications.notify_credential_disabled(user, "Phone")
		self.assertIn(f" on {frappe.local.site}.", self.sent[-1]["message"])

	def test_change_emails_read_a_host_name_with_a_trailing_slash(self):
		self._open_at("https://erp.example.com/")
		notifications.notify_credential_added(self._user(), "Phone")
		self.assertEqual(
			self.sent[0]["message"],
			"A new passkey “Phone” was just added to your account on erp.example.com."
			" If this wasn't you, remove it on your My Passkeys page"
			' (<a href="https://erp.example.com/passkeys">https://erp.example.com/passkeys</a>)'
			" and change your password immediately.",
		)

	def test_flagged_email_sent_once_on_sign_count_regression(self):
		user = self._user()
		self._open_at("https://erp.example.com")
		cred = make_credential(user, sign_count=10, flagged=0)
		result = types.SimpleNamespace(
			new_sign_count=5,
			sign_count_to_store=10,
			backup_state=False,
			sign_count_regression=True,
		)
		ceremony.advance_credential(cred.name, result)
		flagged_mails = [m for m in self.sent if "flag" in m["subject"].lower()]
		self.assertEqual(len(flagged_mails), 1)
		self.assertEqual(
			flagged_mails[0]["message"],
			"Your passkey “Test Passkey” was flagged after a sign-in on erp.example.com: it may have"
			" been copied. If you don't recognize a recent sign-in, remove this passkey on your My"
			' Passkeys page (<a href="https://erp.example.com/passkeys">https://erp.example.com/passkeys</a>)'
			" and contact your administrator.",
		)
		# a second regressed assertion must NOT re-spam (already flagged)
		ceremony.advance_credential(cred.name, result)
		self.assertEqual(len([m for m in self.sent if "flag" in m["subject"].lower()]), 1)

	def test_flagged_email_names_an_unlabelled_passkey_by_its_id(self):
		cred = make_credential(self._user(), sign_count=10, flagged=0)
		frappe.db.set_value("WebAuthn Credential", cred.name, "label", None, update_modified=False)
		result = types.SimpleNamespace(
			new_sign_count=5, sign_count_to_store=10, backup_state=False, sign_count_regression=True
		)
		ceremony.advance_credential(cred.name, result)
		message = next(m["message"] for m in self.sent if "flag" in m["subject"].lower())
		self.assertIn(f"“{cred.name}”", message)
		self.assertNotIn("None", message)

	def test_fallback_risk_event_emails_under_its_own_knob(self):
		"""It is sent when the code step starts, before any code is entered: it says the sign-in
		switched to a code, not that someone signed in with one."""
		user = self._user()
		self._open_at("https://erp.example.com")
		notifications.record_risk_event(notifications.RISK_FALLBACK_USED, user, "otp fallback")
		self.assertEqual(len(self.sent), 1)  # passkey_notify_password_fallback == 1
		self.assertEqual(self.sent[0]["subject"], "A sign-in to your account switched to a one-time code")
		self.assertEqual(
			self.sent[0]["message"],
			"Your account has a passkey, but a sign-in on erp.example.com with your password just switched"
			" to a one-time code (OTP) instead. If this wasn't you, change your password and review your"
			" account security.",
		)

	def test_fallback_risk_event_silent_when_knob_off(self):
		user = self._user()
		arrange_settings(self, passkey_notify_password_fallback=0)
		before = activity_log_count({"user": user})
		notifications.record_risk_event(notifications.RISK_FALLBACK_USED, user, "otp fallback")
		self.assertEqual(self.sent, [])
		self.assertEqual(activity_log_count({"user": user}), before + 1)

	def test_change_email_survives_activity_log_failure(self):
		user = self._user()
		with (
			patch.object(notifications, "_activity_log", side_effect=RuntimeError("audit down")),
			patch("frappe.log_error"),
		):
			notifications.notify_credential_added(user, "Phone")
		self.assertEqual(len(self.sent), 1)

	def test_risk_email_survives_activity_log_failure(self):
		user = self._user()
		with (
			patch.object(notifications, "_activity_log", side_effect=RuntimeError("audit down")),
			patch("frappe.log_error"),
		):
			notifications.record_risk_event(notifications.RISK_FALLBACK_USED, user, "otp fallback")
		self.assertEqual(len(self.sent), 1)

	def test_a_change_email_that_cannot_be_queued_leaves_no_message_for_the_page(self):
		user = self._user()

		def no_account(**kwargs):
			frappe.throw("no account", frappe.OutgoingEmailError)

		frappe.sendmail = no_account
		senders = (
			(lambda: notifications.notify_credential_disabled(user, "Phone"), "change-notification"),
			(lambda: notifications.record_enforcement_incapable(user), "enforcement-incapable"),
			(lambda: notifications.record_sign_out_incomplete(user), "sign-out-incomplete"),
		)
		for send, kind in senders:
			with (
				self.subTest(kind),
				patch("frappe.utils.user.get_system_managers", return_value=["manager@example.com"]),
				patch("frappe.log_error") as log_error,
			):
				before = list(frappe.local.message_log)
				send()
				self.assertEqual(frappe.local.message_log, before)
				log_error.assert_called_with(title=f"passkeys: {kind} email failed")

	def test_a_deadlock_while_writing_a_notice_fails_the_request_instead_of_being_logged(self):
		"""The database has rolled the whole transaction back: the sender raises the deadlock
		rather than logging it and returning as if the request's earlier writes stood."""
		user = self._user()
		senders = {
			"risk event": lambda: notifications.record_risk_event(
				notifications.RISK_FALLBACK_USED, user, "otp"
			),
			"enforcement incapable": lambda: notifications.record_enforcement_incapable(user),
			"change notice": lambda: notifications.notify_credential_disabled(user, "Phone"),
			"sign-out incomplete": lambda: notifications.record_sign_out_incomplete(user),
		}
		deadlock = frappe.QueryDeadlockError("Deadlock found when trying to get lock")
		for failing in ("passkeys.notifications._activity_log", "frappe.sendmail"):
			for kind, send in senders.items():
				with self.subTest(kind, failing=failing):
					with (
						patch("frappe.utils.user.get_system_managers", return_value=["manager@example.com"]),
						patch("frappe.log_error") as log_error,
						patch(failing, side_effect=deadlock),
						self.assertRaises(frappe.QueryDeadlockError),
					):
						send()
					log_error.assert_not_called()

	def test_enforcement_email_survives_audit_failure_and_excludes_reporter(self):
		user = self._user()
		with (
			patch.object(notifications, "_activity_log", side_effect=RuntimeError("audit down")),
			patch(
				"frappe.utils.user.get_system_managers",
				return_value=[user, "manager@example.com", "Administrator"],
			) as get_managers,
			patch("frappe.log_error"),
		):
			notifications.record_enforcement_incapable(user)
		get_managers.assert_called_once_with(only_name=True)
		self.assertEqual(self.sent[0]["recipients"], ["manager@example.com"])
		# CONTRIBUTING.md "Words on screen": the passkey requirement, skips, add a passkey
		self.assertEqual(self.sent[0]["subject"], "A user can't add a passkey for the passkey requirement")
		self.assertEqual(
			self.sent[0]["message"],
			f"{user} must add a passkey to keep signing in, but says their device can't create one. From"
			" the Passkeys section of their User record you can exempt them from the passkey requirement"
			" or reset their skips, or give them a hardware security key.",
		)
