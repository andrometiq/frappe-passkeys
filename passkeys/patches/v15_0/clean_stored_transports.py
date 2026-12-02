# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe

from passkeys import policy


def execute():
	"""Keep only token-shaped transport names on stored passkeys, as a new passkey now gets."""
	frappe.db.auto_commit_on_many_writes = 1  # commit past the write cap instead of failing
	try:
		for row in frappe.get_all("WebAuthn Credential", fields=["name", "transports"]):
			cleaned = policy.clean_stored_transports(row.transports)
			if row.transports and cleaned != row.transports:
				frappe.db.set_value(
					"WebAuthn Credential", row.name, "transports", cleaned, update_modified=False
				)
	finally:
		frappe.db.auto_commit_on_many_writes = 0
