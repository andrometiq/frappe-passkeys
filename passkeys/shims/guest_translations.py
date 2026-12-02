# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""This app's catalog for guest pages: its shipped translations plus the site's Translation
rows for the app's own strings."""

import functools


def get_guest_catalog(lang: str) -> dict:
	from frappe.translate import get_translations_from_apps, get_user_translations

	own = get_own_strings()
	rows = {key: text for key, text in get_user_translations(lang).items() if key in own}
	return {**get_translations_from_apps(lang, apps=["passkeys"]), **rows}


@functools.cache
def get_own_strings() -> frozenset[str]:
	"""The template's strings, keyed the way core keys a Translation row (``source:context``).
	Read once per process."""
	from frappe.gettext.translate import get_catalog

	return frozenset(
		f"{message.id}:{message.context}" if message.context else message.id
		for message in get_catalog("passkeys")
		if message.id
	)
