# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe
from frappe.utils import cint

DEFAULTS = {"passkey_max_per_user": 10, "passkey_reauth_window": 600}


def execute():
	"""A stored 0 meant the default; store the default, so the next settings save validates."""
	if not frappe.db.sql("select 1 from `tabSingles` where doctype=%s limit 1", ("Passkey Settings",)):
		return  # with no row, every field reads its declared default; one written row ends that
	for fieldname, default in DEFAULTS.items():
		if not cint(frappe.db.get_single_value("Passkey Settings", fieldname, cache=False)):
			frappe.db.set_single_value("Passkey Settings", fieldname, default)
	frappe.clear_cache(doctype="Passkey Settings")
