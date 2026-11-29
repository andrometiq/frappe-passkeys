# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""The user menu's **My Passkeys** item, declared in ``hooks.standard_navbar_items``.

Hook path (after_install): this module must not import ``webauthn``."""


def sync_navbar_items():
	"""after_install: v16 syncs app navbar items only on migrate, so a fresh install syncs them too.
	v15 has no such sync."""
	try:
		from frappe.core.doctype.navbar_settings.navbar_settings import sync_standard_items
	except ImportError:
		return
	sync_standard_items()
