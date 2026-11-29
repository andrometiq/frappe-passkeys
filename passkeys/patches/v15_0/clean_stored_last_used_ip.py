# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe

from passkeys.ceremony import is_ip_address


def execute():
	"""Blank a stored last-use address that isn't an IP address, as a sign-in now stores it."""
	for row in frappe.get_all(
		"WebAuthn Credential", filters={"last_used_ip": ["is", "set"]}, fields=["name", "last_used_ip"]
	):
		if not is_ip_address(row.last_used_ip):
			frappe.db.set_value("WebAuthn Credential", row.name, "last_used_ip", None, update_modified=False)
