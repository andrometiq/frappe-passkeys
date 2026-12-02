# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import base64
import contextlib
import functools
import re

import frappe
from frappe import _
from frappe.model import display_fieldtypes
from frappe.model.document import Document
from frappe.utils import cint, cstr, escape_html, strip_html

from passkeys import ceremony, policy
from passkeys.passkeys.doctype.webauthn_user_handle.webauthn_user_handle import (
	lock_login_floor,
	lock_user_handle,
)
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


def sign_out_revoked_owner(
	name: str, user: str, *, removed: bool, by_owner: bool, warn_in_reply: bool
) -> None:
	"""End the owner's sessions for good once passkey ``name``'s revocation (a delete with
	``removed``, a disable otherwise) commits (session.end_sessions): all of them when someone else
	revoked it (the actor's sessions belong to another user and stay), all but the current one when
	the owner did, so a lost device's session ends too. It reads after the commit, so a sign-in that
	committed before it is listed and any later one reads the revoked row and fails. Nothing happens
	when the revocation was rolled back. A sign-out that could not end and mark every session is
	reported, the warning in the reply with ``warn_in_reply`` and over the socket otherwise.
	Frappe runs it from the commit's after-commit queue, which a commit inside another sign-out may
	run on: it commits its own writes and never raises, so the rest of the queue runs."""
	try:
		if _is_revocation_rolled_back(name, removed=removed):
			return
		if not _end_owner_sessions(user, by_owner=by_owner):
			_report_incomplete_sign_out(user, warn_in_reply=warn_in_reply)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
	except Exception:
		_report_failed_sign_out(user, warn_in_reply=warn_in_reply)


def _is_revocation_rolled_back(name: str, *, removed: bool) -> bool:
	if removed:
		return bool(frappe.db.exists("WebAuthn Credential", name))
	return bool(cint(frappe.db.get_value("WebAuthn Credential", name, "enabled")))


def _end_owner_sessions(user: str, *, by_owner: bool) -> bool:
	"""``end_sessions`` for the owner; False (logged) when it failed. A sign-out of the same owner
	that runs from a commit inside this one (two of their passkeys revoked together) returns True
	at once: the sessions are ended here, each once."""
	running = frappe.flags.setdefault("passkeys_ending_sessions", set())
	if (user, by_owner) in running:
		return True
	running.add((user, by_owner))
	message_count = len(frappe.local.message_log)
	try:
		return end_sessions(user, keep_current=by_owner)
	except Exception:
		del frappe.local.message_log[message_count:]  # Frappe would show it instead of the warning
		_log_sign_out_error("passkeys: sign-out failed", user)
		return False
	finally:
		running.discard((user, by_owner))


def _report_incomplete_sign_out(user: str, *, warn_in_reply: bool) -> None:
	"""A sign-out that could not end and mark every session: a risk event, an email to the System
	Managers, and a warning to the acting user. A part that fails is logged; the rest still runs."""
	from passkeys import notifications

	try:
		notifications.record_sign_out_incomplete(user)
	except Exception:  # after the revocation committed: log it and still warn
		_log_sign_out_error("passkeys: sign-out report failed", user)
	try:
		if "System Manager" in frappe.get_roles():
			message = _(
				"The passkey no longer works, but some of {0}'s sessions may still be signed in. Clear the site cache once it can be reached: see {1}."
			)
		else:
			message = _(
				"The passkey no longer works, but some of {0}'s sessions may still be signed in. Ask an administrator to clear the site cache: see {1}."
			)
		link = notifications.sign_out_recovery_link()
		frappe.msgprint(
			message.format(escape_html(user), link), indicator="orange", realtime=not warn_in_reply
		)
	except Exception:
		_log_sign_out_error("passkeys: sign-out warning failed", user)


def _report_failed_sign_out(user: str, *, warn_in_reply: bool) -> None:
	"""A sign-out that failed outside ``end_sessions``: logged and reported as incomplete, on a path
	that never raises. When the database can't take the log, it goes through the cache."""
	try:
		_log_sign_out_error("passkeys: sign-out failed", user)
		_report_incomplete_sign_out(user, warn_in_reply=warn_in_reply)
		frappe.db.commit()  # nosemgrep: frappe-manual-commit
	except Exception:
		with contextlib.suppress(Exception):
			_log_sign_out_error("passkeys: sign-out failed", user, defer_insert=True)


def _log_sign_out_error(title: str, user: str, **kwargs) -> None:
	"""Log the error being handled against the owner's User, without the traceback's variables:
	they hold session ids."""
	frappe.log_error(
		title=title, message=frappe.get_traceback(), reference_doctype="User", reference_name=user, **kwargs
	)


class WebAuthnCredential(ReadOnlyWhileImpersonated, Document):
	def save(self, *args, **kwargs):
		# The owner's handle before this row, in the order every writer takes them.
		if not self.is_new():
			lock_user_handle(self.user)
		return super().save(*args, **kwargs)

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

	def after_insert(self):
		# An enabled passkey inserted on the actor's own permission (a restore from Deleted
		# Document, a Desk or REST insert) is told to its owner as a re-enable or an add is. The
		# app's own inserts skip it: registration sends its own notice.
		if self.flags.ignore_permissions or not cint(self.enabled):
			return
		from passkeys import notifications

		label = self.label or self.name
		if self.flags.from_restore:
			notifications.notify_credential_enabled(self.user, label)
		else:
			notifications.notify_credential_added(self.user, label)

	def on_update(self):
		# A disable (preferred to a delete, for forensics) tells the owner and signs them out once
		# it commits. A re-enable is told too.
		if self._is_enabling():
			from passkeys import notifications

			notifications.notify_credential_enabled(self.user, self.label or self.name)
		if self._is_disabling():
			self._notify(removed=False)
			self._queue_sign_out(removed=False)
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
		self._guard_last_login_method("delete", wait=False)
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
		self._notify(removed=True)
		self._queue_sign_out(removed=True)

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

	def _guard_last_login_method(self, action: str, *, wait: bool = True):
		"""Refuse removing/disabling the caller's final passkey-capable credential
		when the owner would then have no login method (census mirroring
		``validate_user_pass_login``). Serialized: every writer of the lockout
		invariant queues on the owner's handle row and re-checks against locking
		reads — a plain count re-reads the REPEATABLE READ snapshot even after the
		lock, which is what let two overlapping removals each see a survivor and
		drop every credential of a passkey-only user. A delete holds this row already,
		so it doesn't wait for the handle (``wait=False``)."""
		passkey_only, usable_names = lock_login_floor(self.user, wait=wait)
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

	def _queue_sign_out(self, *, removed: bool):
		"""Sign the owner out once this revocation commits (:func:`sign_out_revoked_owner`). Not
		on Remove stale passkeys: a stale passkey cannot sign in here."""
		if self.flags.passkeys_remove_stale:
			return
		frappe.db.after_commit.add(
			functools.partial(
				sign_out_revoked_owner,
				self.name,
				self.user,
				removed=removed,
				by_owner=self._is_by_owner(),
				warn_in_reply=bool(self.flags.passkeys_warn_in_reply),
			)
		)

	def _is_by_owner(self) -> bool:
		return frappe.session.user == self.user

	def _notify(self, *, removed: bool):
		from passkeys import notifications

		label = self.label or self.name
		# someone else revoked it, so the queued sign-out ends every session of the owner
		is_signed_out = not (self.flags.passkeys_remove_stale or self._is_by_owner())
		if removed:
			notifications.notify_credential_removed(
				self.user, label, by_owner=self._is_by_owner(), is_signed_out=is_signed_out
			)
		else:
			notifications.notify_credential_disabled(self.user, label, is_signed_out=is_signed_out)
