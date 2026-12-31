# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""``/passkey-setup``: where a one-time setup link opens. The page itself knows nothing: the
link's token stays in the URL fragment, and ``passkeys.api.setup_link`` checks it."""

import frappe

from passkeys import install
from passkeys.www.passkeys import add_page_assets

no_cache = 1


def get_context(context):
	if install.dormant():
		raise frappe.DoesNotExistError(frappe._("Passkeys are served natively by this site."))
	context.no_cache = 1
	context.no_breadcrumbs = True
	add_page_assets(
		context, ("passkey_common.bundle.js", "passkey_setup.bundle.js"), ("passkey_manage.bundle.css",)
	)
	return context
