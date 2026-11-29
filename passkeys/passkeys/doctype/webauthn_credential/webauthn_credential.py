# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import base64
import re

import frappe
from frappe import _
from frappe.model import display_fieldtypes
from frappe.model.document import Document
from frappe.utils import cint, cstr, escape_html, strip_html

from passkeys import ceremony, policy
from passkeys.passkeys.doctype.webauthn_user_handle.webauthn_user_handle import lock_login_floor
from passkeys.session import ReadOnlyWhileImpersonated, end_sessions

LABEL_MAX_LENGTH = 140
SAVEABLE_FIELDS = ("label", "enabled")
# The app writes these itself, with frappe.db.set_value after a verified use, never with a save.
APP_WRITTEN_FIELDS = (
	"sign_count",
	"backup_state",
	"uv_initialized",
	"flagged",
	"flagged_reason",
	"last_used_at",
	"last_used_ip",
)


class FlaggedPasskeyKept(frappe.ValidationError):
	pass


def clean_label(label: str) -> str:
	"""A passkey name as stored: tags stripped, then every ``<`` and ``>`` dropped (a tag left
	open survives ``strip_html``), trimmed and capped."""
	return re.sub(r"[<>]", "", strip_html(label)).strip()[:LABEL_MAX_LENGTH]


def clean_client_data_json(value: str) -> str:
	"""A registration's client data as stored: re-encoded from the bytes the WebAuthn library
	decodes it to (padding added, other characters dropped), or blank when it doesn't decode."""
	if not value:
		return value
	try:
		decoded = base64.urlsafe_b64decode(f"{value}===")
	except ValueError:  # binascii.Error is one
		return ""
	return base64.urlsafe_b64encode(decoded).rstrip(b"=").decode()


def as_inserted(row: dict) -> dict:
	"""``row`` with the values an insert cleans: the RP ID, and those the browser or the request
	sent."""
	label = row.get("label")
	return {
		**row,
		"rp_id": policy.normalize_rp_id(row.get("rp_id")),
		"label": clean_label(label) if label else label,
		"transports": policy.clean_stored_transports(row.get("transports")),
		"last_used_ip": ceremony.clean_ip_address(row.get("last_used_ip")),
		"client_data_json": clean_client_data_json(row.get("client_data_json")),
	}


class WebAuthnCredential(ReadOnlyWhileImpersonated, Document):
	def validate(self):
		super().validate()
		if self.is_new():
			self.rp_id = policy.normalize_rp_id(self.rp_id)
			self.transports = policy.clean_stored_transports(self.transports)
			self.last_used_ip = ceremony.clean_ip_address(self.last_used_ip)
			self.client_data_json = clean_client_data_json(self.client_data_json)
		self._sanitize_label()
		self._enforce_write_once_invariants()
		if self._is_disabling():
			# lockout interlock (soft-disable direction): refuse before the write.
			self._guard_last_login_method("disable")

	def on_update(self):
		# A disable (preferred to a delete, for forensics) ends the owner's sessions, then tells
		# the owner. Fires after the write persisted. A re-enable is told too.
		if self._is_enabling():
			from passkeys import notifications

			notifications.notify_credential_enabled(self.user, self.label or self.name)
		if self._is_disabling():
			self._notify(removed=False, is_signed_out=self._sign_out_owner())
			self._report_incomplete_sign_out()
			if not self.flags.passkeys_sign_out_incomplete:
				frappe.msgprint(
					_("{0} is disabled and can't be used to sign in.").format(
						escape_html(self.label or self.name)
					),
					alert=True,
					indicator="green",
				)

	def on_trash(self):
		super().on_trash()
		# admin/recovery interlock: a System Manager form-delete of the last
		# enabled credential of a passkey-only user (or under disable_user_pass_login)
		# would produce the documented total lockout — refuse with remediation. The
		# guard decides on fresh, locked reads (never this transaction's snapshot)
		# whether the row still counts as an enabled credential. The User on_trash
		# cascade uses raw ``frappe.db.delete``, which does NOT fire this hook, so
		# deleting a User is never blocked by it.
		self._guard_last_login_method("delete")
		# delete_doc may load a removed row from its earlier repeatable-read snapshot.
		current = frappe.db.get_value(
			self.doctype, self.name, ["name", "flagged"], as_dict=True, for_update=True
		)
		if not current:
			raise frappe.DoesNotExistError(doctype=self.doctype)
		if self.flags.passkeys_remove_stale and cint(current.flagged):
			raise FlaggedPasskeyKept

	def after_delete(self):
		# Single source for the endpoint delete and a form delete.
		self._notify(removed=True, is_signed_out=self._sign_out_owner())
		self._report_incomplete_sign_out()

	def _is_disabling(self) -> bool:
		"""True iff this save flips ``enabled`` 1→0 (disable direction)."""
		return not self.is_new() and self._was_enabled() and not cint(self.enabled)

	def _is_enabling(self) -> bool:
		"""True iff this save flips ``enabled`` 0→1."""
		return not self.is_new() and not self._was_enabled() and bool(cint(self.enabled))

	def _was_enabled(self) -> bool:
		before = self.get_doc_before_save()
		return bool(
			cint(before.enabled) if before else cint(frappe.db.get_value(self.doctype, self.name, "enabled"))
		)

	def _sanitize_label(self):
		# server-side length-cap + sanitize (stored-XSS class)
		if self.label:
			self.label = clean_label(self.label)

	def _enforce_write_once_invariants(self):
		"""A save changes only :data:`SAVEABLE_FIELDS`, checked here on the server.
		:data:`APP_WRITTEN_FIELDS` keep their stored values, so a form opened before the
		passkey's latest use still saves; a change to any other field of the app's is refused."""
		if self.is_new():
			return
		before = self.get_doc_before_save() or frappe.get_doc(self.doctype, self.name)
		for fieldname in APP_WRITTEN_FIELDS:
			self.set(fieldname, before.get(fieldname))
		changed = [
			_(df.label)
			for df in self.meta.fields
			if df.fieldname not in SAVEABLE_FIELDS
			and not getattr(df, "is_custom_field", False)
			and df.fieldtype not in display_fieldtypes
			and cstr(self.get(df.fieldname)) != cstr(before.get(df.fieldname))
		]
		if changed:
			frappe.throw(
				_("Only Label and Enabled of a WebAuthn Credential can be changed, not {0}.").format(
					", ".join(changed)
				)
			)

	def _guard_last_login_method(self, action: str):
		"""Refuse removing/disabling the caller's final passkey-capable credential
		when the owner would then have no login method (census mirroring
		``validate_user_pass_login``). Serialized: every writer of the lockout
		invariant queues on the owner's handle row and re-checks against locking
		reads — a plain count re-reads the REPEATABLE READ snapshot even after the
		lock, which is what let two overlapping removals each see a survivor and
		drop every credential of a passkey-only user."""
		passkey_only, usable_names = lock_login_floor(self.user)
		if any(name != self.name for name in usable_names):
			return  # another enabled credential survives
		if self.name not in usable_names:
			return  # not an enabled credential (fresh, under lock) — dropping it removes no login method
		if passkey_only or frappe.get_system_settings("disable_user_pass_login"):
			frappe.throw(
				_(
					"Cannot {0} the only enabled passkey of {1}: passkey-only sign-in is on for that"
					" account, so this would lock them out. Turn off Passkey-only sign-in on their User"
					" record (Passkeys section), or on their WebAuthn User Handle, then retry."
				).format(action, self.user)
				if passkey_only
				else _(
					"Cannot {0} the only enabled passkey of {1}: Disable Username/Password Login is on "
					"in System Settings. Add another enabled passkey or turn off Disable Username/Password Login "
					"in System Settings, then retry."
				).format(action, self.user),
				frappe.ValidationError,
			)

	def _sign_out_owner(self) -> bool:
		"""End the owner's sessions for good (session.end_sessions): all of them when someone
		else revoked this passkey (the actor's sessions belong to another user and stay), all but
		the current one when the owner did, so a lost device's session ends too. The stale-passkey
		bulk removal is left out: a stale passkey cannot sign in here, and the commits would
		release the RP lock that removal holds. Returns whether the owner was signed out
		everywhere; flags a sign-out that could not end and mark every session. A failure past the
		commit is logged and flagged instead of raised, so the emails and audit rows still go."""
		if self.flags.passkeys_remove_stale:
			return False
		by_owner = self._is_by_owner()
		# A fresh snapshot: a sign-in that committed while this request waited on the row lock
		# is listed too; any later one reads the revoked row and fails.
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
		message_count = len(frappe.local.message_log)
		try:
			is_complete = end_sessions(self.user, keep_current=by_owner)
		except Exception:
			del frappe.local.message_log[message_count:]  # Frappe would show it instead of the warning
			frappe.log_error(title="passkeys: sign-out failed", message=frappe.get_traceback())
			is_complete = False
		self.flags.passkeys_sign_out_incomplete = not is_complete
		return not by_owner

	def _report_incomplete_sign_out(self):
		"""A sign-out that could not end and mark every session: a risk event, an email to the System
		Managers, and a warning to the acting user."""
		if not self.flags.passkeys_sign_out_incomplete:
			return
		from passkeys import notifications

		notifications.record_sign_out_incomplete(self.user)
		if "System Manager" in frappe.get_roles():
			message = _(
				"The passkey no longer works, but some of {0}'s sessions may still be signed in. Clear the site cache once it can be reached: see {1}."
			)
		else:
			message = _(
				"The passkey no longer works, but some of {0}'s sessions may still be signed in. Ask an administrator to clear the site cache: see {1}."
			)
		link = notifications.sign_out_recovery_link()
		frappe.msgprint(message.format(escape_html(self.user), link), indicator="orange")

	def _is_by_owner(self) -> bool:
		return frappe.session.user == self.user

	def _notify(self, *, removed: bool, is_signed_out: bool):
		from passkeys import notifications

		label = self.label or self.name
		if removed:
			notifications.notify_credential_removed(
				self.user, label, by_owner=self._is_by_owner(), is_signed_out=is_signed_out
			)
		else:
			notifications.notify_credential_disabled(self.user, label, is_signed_out=is_signed_out)
