# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe

from passkeys.ceremony import clean_ip_address


def execute():
	"""Store a last-use address as a sign-in now stores it: the IP address without a port, or blank."""
	frappe.db.auto_commit_on_many_writes = 1  # commit past the write cap instead of failing
	try:
		for row in frappe.get_all(
			"WebAuthn Credential", filters={"last_used_ip": ["is", "set"]}, fields=["name", "last_used_ip"]
		):
			address = clean_ip_address(row.last_used_ip)
			if address != row.last_used_ip:
				frappe.db.set_value(
					"WebAuthn Credential", row.name, "last_used_ip", address, update_modified=False
				)
	finally:
		frappe.db.auto_commit_on_many_writes = 0
