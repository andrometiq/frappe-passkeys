# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Test base-class shim: `IntegrationTestCase` on v16+/develop,
`FrappeTestCase` on v15 — without it the v15 CI leg fails at import."""

import json
from contextlib import contextmanager

import frappe

from passkeys.tests.committed_state import restore_rows

try:
	from frappe.tests import IntegrationTestCase as FrappeIntegrationTestCase
except ImportError:  # v15
	from frappe.tests.utils import FrappeTestCase as FrappeIntegrationTestCase

__all__ = [
	"REQUEST_HOST_URL_CONF",
	"SPOOFED_BASE_URL",
	"SPOOFED_HOST",
	"SPOOFED_HOST_HEADERS",
	"IntegrationTestCase",
	"PinnedSiteRp",
	"WebAuthnAssertMixin",
	"activity_log_count",
	"arrange_clean_login_policy",
	"arrange_mode_floor",
	"arrange_saveable_system_settings",
	"arrange_settings",
	"arrange_site_rp",
	"bust_system_settings_cache",
	"clear_enforced_roles",
	"deferred_error_logs",
	"flush_settings_cache",
	"is_signed_out_by_frappe",
	"keep_settings",
	"present_grant",
]

# A sibling subdomain inside the test RP ID: the RP-scope filter alone cannot refuse it.
SPOOFED_HOST = "evil.example.com"
# The spoofed request's own scheme and host: werkzeug defaults to http, and a regression that
# read the site origin off the request would then be refused on the scheme alone.
SPOOFED_BASE_URL = f"https://{SPOOFED_HOST}"
SPOOFED_HOST_HEADERS = (
	("Host", SPOOFED_HOST),
	("X-Forwarded-Host", SPOOFED_HOST),
	("X-Forwarded-Proto", "https"),
)
# No host_name, no hostname and no dev-server port: frappe.utils.get_url() then answers the
# request's own Host, as on a production site, so code that trusted it would accept SPOOFED_HOST.
REQUEST_HOST_URL_CONF = {"host_name": "", "hostname": "", "http_port": None, "webserver_port": None}


class IntegrationTestCase(FrappeIntegrationTestCase):
	"""Restore committed class fixtures before Frappe's rollback cleanup."""

	@classmethod
	def setUpClass(cls):
		super().setUpClass()
		from passkeys.tests.committed_state import capture, restore

		cls.addClassCleanup(restore, capture(), f"{cls.__module__}.{cls.__qualname__}")


class WebAuthnAssertMixin:
	"""Shared soft-authenticator assertion builder for the request-cycle harnesses
	(login / second-factor / confirm), which all pin the same test RP."""

	def _assert(self, auth, options, **kw):
		return auth.assertion(
			challenge_b64=options["challenge"], rp_id="example.com", origin="https://example.com", **kw
		)


def flush_settings_cache():
	"""Immediately invalidate Passkey Settings, including transactional reads.

	Frappe registers ``addClassCleanup(_rollback_db)``: rollback happens once per
	class, not between tests. Clear the shared cache explicitly so a settings
	read from one test cannot survive into the next.
	"""
	frappe.clear_document_cache("Passkey Settings", "Passkey Settings")
	frappe.cache.delete_value("document_cache::Passkey Settings::Passkey Settings")


def bust_system_settings_cache():
	"""Drop every cached copy of System Settings in this process, synchronously.

	``clear_document_cache`` deletes the Redis key and ``frappe.local.system_settings``,
	but v16+ read System Settings through ``frappe.client_cache``, whose in-process copy is
	only dropped when the asynchronous invalidation message arrives; a read right after a
	write can return the old value (seen in CI as a leaked ``disable_user_pass_login``)."""
	frappe.clear_document_cache("System Settings", "System Settings")
	frappe.local.system_settings = None
	if getattr(frappe, "client_cache", None):
		frappe.client_cache.delete_value(frappe.get_document_cache_key("System Settings", "System Settings"))


SETTINGS_CACHE_FLUSH = {
	"Passkey Settings": flush_settings_cache,
	"System Settings": bust_system_settings_cache,
}


def keep_settings(testcase, *fields, doctype="Passkey Settings"):
	"""After the test, put back the exact stored rows of ``fields`` (the whole single when none
	are named), whatever wrote them. Never commits: the class finalizer owns committed state."""
	scope = {"doctype": doctype, **({"field": ["in", list(fields)]} if fields else {})}
	rows = frappe.db.get_values("Singles", scope, "*", as_dict=True, order_by="field")
	testcase.addCleanup(SETTINGS_CACHE_FLUSH[doctype])
	testcase.addCleanup(restore_rows, "Singles", scope, rows)


def arrange_settings(testcase, doctype="Passkey Settings", **values):
	"""Write ``values`` into a settings single for one test; ``keep_settings`` restores them."""
	keep_settings(testcase, *values, doctype=doctype)
	frappe.db.set_single_value(doctype, values, update_modified=False)
	SETTINGS_CACHE_FLUSH[doctype]()


def clear_enforced_roles(testcase):
	"""Empty Selected roles for one test; put back the exact child rows after it."""
	scope = {"parent": "Passkey Settings", "parenttype": "Passkey Settings"}
	rows = frappe.db.get_values("Passkey Enforcement Role", scope, "*", as_dict=True, order_by="name")
	testcase.addCleanup(flush_settings_cache)
	testcase.addCleanup(restore_rows, "Passkey Enforcement Role", scope, rows)
	frappe.db.delete("Passkey Enforcement Role", scope)
	flush_settings_cache()


def is_signed_out_by_frappe(exc) -> bool:
	"""Run ``exc`` through Frappe's real request error handler and report whether it
	deletes the session cookie."""
	from frappe.app import handle_exception
	from frappe.auth import CookieManager, LoginManager
	from frappe.utils import set_request

	set_request(method="POST", path="/api/method/passkeys.error_probe")
	frappe.local.cookie_manager = CookieManager()
	frappe.local.form_dict = frappe._dict()
	frappe.local.response = frappe._dict()
	sid = frappe.session.sid
	frappe.local.login_manager = LoginManager.__new__(LoginManager)
	try:
		raise exc
	except frappe.AuthenticationError:
		handle_exception(exc)  # inside ``except``: the handler formats the live traceback
	finally:
		del frappe.local.login_manager
		frappe.session.sid = sid
	return "sid" in frappe.local.cookie_manager.to_delete


def arrange_mode_floor(testcase):
	"""Satisfy the passkey-mode floor so a test may create ``passkey_only_login=1``.

	``WebAuthn User Handle`` refuses ``passkey_only_login`` unless a global passkey
	login mode is enabled (``lock_passkey_mode_floor``). A fresh site has both modes
	off, so a test that mints a flagged handle (or toggles ``set_passkey_only_login``)
	without arranging the floor throws. Snapshot ``login_with_passkey``, enable it,
	flush the settings cache, and register LIFO cleanup that restores the captured
	value first and flushes second — the same idiom as the arranged modules
	(``test_passkey_only_veto`` / ``test_lockout_race`` / ``test_passkey``)."""
	arrange_settings(testcase, login_with_passkey=1)


def arrange_clean_login_policy(testcase):
	"""Pin ``disable_user_pass_login=0`` for a test that removes or disables a user's
	last enabled credential.

	The last-login-method guard (``_guard_last_login_method``) refuses dropping the
	final enabled credential of a user while site-wide ``disable_user_pass_login`` is
	on. An earlier module can leave that setting on — committed past the runner's
	class-end rollback, or merely cached on ``frappe.local.system_settings`` (which the
	rollback does not clear, and which ``flush_settings_cache`` does not touch). A test
	that deletes a credential as arrangement, without pinning the setting, then trips
	the guard under whatever test order the active Frappe branch happens to pick — the
	upstream-drift failure this closes. Snapshot the current value, force it off AND
	bust both caches, and register a cache-busting restore — the same no-commit idiom as
	``arrange_mode_floor``. Do NOT commit here: a committing cleanup would persist any
	other pending write in the test (e.g. a sibling ``or 0`` restore) past the rollback
	and leak it into later modules."""
	arrange_settings(testcase, doctype="System Settings", disable_user_pass_login=0)


def arrange_saveable_system_settings(testcase):
	"""Fill System Settings' mandatory ``language`` / ``time_zone`` if blank, so a test
	may ``save()`` the document.

	A site created without the setup wizard (CI's fresh site) leaves both empty, and
	every System Settings save then raises ``MandatoryError`` — which a test expecting
	a floor's ``ValidationError`` would otherwise accept by accident. The fill values
	are Frappe's own fallbacks for the blank fields, so runtime behaviour is unchanged.
	Commits both the fill and the restore: the concurrency tests save from separate
	connections, and a committed fill must not outlive the test."""
	fallbacks = {"language": "en", "time_zone": "Asia/Kolkata"}
	blank = [field for field in fallbacks if not frappe.db.get_single_value("System Settings", field)]
	if not blank:
		return

	def _set(values):
		for field, value in values.items():
			frappe.db.set_single_value("System Settings", field, value)
		frappe.db.commit()
		bust_system_settings_cache()

	testcase.addCleanup(_set, dict.fromkeys(blank))
	_set({field: fallbacks[field] for field in blank})


def present_grant(token: str) -> None:
	"""Attach a confirmation grant as the client's retry does: the X-Passkey-Grant header,
	added to this request's method, path and other headers."""
	from frappe.utils import set_request

	from passkeys.session import GRANT_HEADER

	request = getattr(frappe.local, "request", None)
	headers = [
		(name, value)
		for name, value in (request.headers.items() if request else ())
		if name.lower() != GRANT_HEADER.lower()
	]
	set_request(
		method=request.method if request else "POST",
		path=request.path if request else "/",
		headers=[*headers, (GRANT_HEADER, token)],
	)


def activity_log_count(filters: dict) -> int:
	"""Activity Log rows matching ``filters``. Read through the document API: on develop
	Activity Log is a virtual DocType backed by a separate log store, so there is no
	``tabActivity Log`` for ``frappe.db`` to count."""
	return len(frappe.get_all("Activity Log", filters=filters, pluck="name"))


@contextmanager
def deferred_error_logs(title: str):
	"""Run the block as a request core rolls back, and collect the Error Log records titled
	``title`` that wait in core's deferred-insert queue. Takes every record the block queued
	out of the queue, so none lands later in the suite."""
	from frappe.deferred_insert import queue_prefix

	queue = f"{queue_prefix}Error Log"
	before = set(frappe.cache.lrange(queue, 0, -1))
	records = []
	frappe.db.savepoint("request")
	try:
		yield records
	finally:
		frappe.db.rollback(save_point="request")  # what app.py does to a request that raised
		queued = [raw for raw in frappe.cache.lrange(queue, 0, -1) if raw not in before]
		for raw in queued:
			frappe.cache.lrem(frappe.cache.make_key(queue), 1, raw)
		records.extend(record for record in map(json.loads, queued) if record.get("method") == title)


def arrange_site_rp(testcase):
	"""Pin an operational RP without committing the test transaction."""
	arrange_settings(testcase, passkey_rp_id="example.com", passkey_origins="https://example.com")


class PinnedSiteRp:
	def setUp(self):
		super().setUp()
		arrange_site_rp(self)
