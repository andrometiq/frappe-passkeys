# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe

from passkeys.passkeys.doctype.webauthn_credential.webauthn_credential import clean_label


def execute():
	"""Drop every ``<`` and ``>`` from stored passkey names, as a save now does."""
	frappe.db.auto_commit_on_many_writes = 1  # commit past the write cap instead of failing
	try:
		for row in frappe.get_all(
			"WebAuthn Credential", filters={"label": ["is", "set"]}, fields=["name", "label"]
		):
			cleaned = clean_label(row.label)
			if cleaned != row.label:
				frappe.db.set_value("WebAuthn Credential", row.name, "label", cleaned, update_modified=False)
	finally:
		frappe.db.auto_commit_on_many_writes = 0
