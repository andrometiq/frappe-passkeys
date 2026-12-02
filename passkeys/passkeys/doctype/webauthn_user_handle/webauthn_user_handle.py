# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe
from frappe import _
from frappe.model.document import Document
from frappe.utils import cint

from passkeys import policy
from passkeys.session import ReadOnlyWhileImpersonated


def lock_passkey_modes() -> frappe._dict:
	"""Lock the Passkey Settings Single rows and return login modes and RP settings, read current.

	Every writer takes its locks in one order: these rows, then the User, then the user's WebAuthn
	User Handle (:func:`lock_user_handle`), then their WebAuthn Credential rows. Mode-floor writers
	(Passkey Settings saves, passkey-only flag enables, the System Settings floor guards) take this
	one first. It lives until the transaction ends, so two writers cannot each validate the other's
	stale pre-change state.
	"""
	rows = frappe.db.sql(
		"SELECT `field`, `value` FROM `tabSingles` WHERE `doctype` = %s FOR UPDATE",
		("Passkey Settings",),
		as_dict=True,
	)
	values = {row.field: row.value for row in rows}
	return frappe._dict(
		**{field: values.get(field) for field in policy.RP_SETTINGS_FIELDS},
		login_with_passkey=cint(values.get("login_with_passkey")),
		passkey_as_second_factor=cint(values.get("passkey_as_second_factor")),
	)


def lock_passkey_mode_floor() -> bool:
	"""Take :func:`lock_passkey_modes`; True when any passkey login mode is on."""
	modes = lock_passkey_modes()
	return bool(modes.login_with_passkey or modes.passkey_as_second_factor)


def lock_user_handle(user: str, *, wait: bool = True) -> int:
	"""Lock ``user``'s WebAuthn User Handle row and return its ``passkey_only_login``. It comes
	before the user's credential rows (:func:`lock_passkey_modes` has the whole order).
	``wait=False`` is the credential delete's, which already holds its credential row here: a
	handle another writer holds refuses the delete at once with ``QueryTimeoutError`` instead of
	waiting for it."""
	try:
		flag = frappe.db.get_value(
			"WebAuthn User Handle", {"user": user}, "passkey_only_login", for_update=True, wait=wait
		)
	except (frappe.QueryTimeoutError, frappe.QueryDeadlockError):
		if wait:
			raise
		frappe.throw(
			_(
				"This passkey can't be deleted right now: its owner's passkeys are being changed. Try again in a moment."
			),
			exc=frappe.QueryTimeoutError,
		)
	return cint(flag)


def lock_login_floor(user: str, *, wait: bool = True) -> tuple[int, list[str]]:
	"""Serialize every writer of the lockout invariant — ``passkey_only_login = 1
	⇒ ≥1 enabled credential`` — and return both of its sides, freshly read under
	lock: ``(passkey_only_login, enabled credential names)``.

	Locks the user's ``WebAuthn User Handle`` row (:func:`lock_user_handle`, with ``wait``):
	the single lock object shared by credential delete/disable and the flag toggle, so
	overlapping writers queue instead of racing. The credential census is then a
	**locking** read too, because under InnoDB REPEATABLE READ a plain
	``frappe.db.count`` keeps returning the transaction's snapshot even after the
	lock is acquired — exactly the race that let two overlapping deletes each see
	the other credential survive, pass both guards, and lock a passkey-only user
	out. Registration seeds the handle row before the first credential ever
	inserts, so credential owners always have a row to lock; should it be missing
	anyway, the flag reads 0 and the credential row locks still serialize
	credential-vs-credential writers.
	"""
	flag = lock_user_handle(user, wait=wait)
	site = policy.get_site_rp_id(policy.read_rp_settings())
	if not site:
		return flag, []
	names = frappe.db.get_values(
		"WebAuthn Credential",
		{"user": user, "enabled": 1, "rp_id": site},
		"name",
		order_by=None,
		for_update=True,
		pluck=True,
	)
	return flag, list(names or [])


class WebAuthnUserHandle(ReadOnlyWhileImpersonated, Document):
	def save(self, *args, **kwargs):
		# Passkey-only sign-in on: the mode lock comes before this row, as for every writer. The flag
		# is read off the document, not the stored row, which an unlocked read may see stale.
		if not self.is_new() and cint(self.passkey_only_login):
			lock_passkey_modes()
		return super().save(*args, **kwargs)

	def on_trash(self):
		super().on_trash()
		user = frappe.db.get_value("WebAuthn User Handle", self.name, "user", for_update=True)
		if frappe.db.get_value("WebAuthn Credential", {"user": user}, "name", for_update=True):
			frappe.throw(_("Remove this user's passkeys before deleting their WebAuthn User Handle."))

	def validate(self):
		super().validate()
		self._enforce_immutable_identity()
		self._enforce_credential_floor()

	def on_update(self):
		# Every writer (the owner's switch, the User record's button, the form) tells the owner.
		before = self.get_doc_before_save()
		if before and cint(before.passkey_only_login) != cint(self.passkey_only_login):
			from passkeys import notifications

			notifications.notify_passkey_only_changed(
				self.user, is_on=bool(cint(self.passkey_only_login)), by=frappe.session.user
			)

	def _enforce_immutable_identity(self):
		if self.is_new():
			return
		before = self._previous_values()
		if self.user != before.user:
			frappe.throw(_("The user of a WebAuthn User Handle can never change."))
		if self.handle != before.handle:
			frappe.throw(_("A WebAuthn user handle is immutable."))

	def _enforce_credential_floor(self):
		"""Turning on passkey-only sign-in requires ≥1 enabled credential.
		This binds every writer (endpoint, Desk form, System Manager) — without
		it, a toggle on a credential-less user is an instant total lockout. The
		census is read under the invariant lock: a snapshot ``exists`` could miss
		a concurrent delete's commit and re-open the lockout race from the flag
		side."""
		if not cint(self.passkey_only_login):
			return
		if not self.is_new() and cint(self._previous_values().passkey_only_login):
			return
		if not lock_passkey_mode_floor():
			frappe.throw(_("Passkey-only sign-in requires at least one passkey login mode to be enabled."))
		if not lock_login_floor(self.user)[1]:
			frappe.throw(
				_("Passkey-only sign-in requires at least one enabled passkey for user {0}.").format(
					self.user
				)
			)

	def _previous_values(self):
		before = self.get_doc_before_save()
		if before:
			return before
		values = frappe.db.get_value(
			self.doctype, self.name, ["user", "handle", "passkey_only_login"], as_dict=True
		)
		return values or frappe._dict()
