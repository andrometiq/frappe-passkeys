# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Every ``frappe.log_error`` whose request rolls back passes ``defer_insert=True``: one in a
request that raises afterwards (here or in a caller), during a GET, or in an ``after_request``
hook. Without it the rollback discards the Error Log row."""

from contextlib import ExitStack, suppress
from types import SimpleNamespace
from unittest.mock import patch

import frappe
from frappe import auth

from passkeys import boot, ceremony, install, passkey, session, state
from passkeys.shims import login_page, portal_nudge
from passkeys.tests.compat import IntegrationTestCase


def _raising(target, attribute):
	return patch.object(target, attribute, side_effect=RuntimeError("forced"))


def _local(attribute, value):
	return patch.object(frappe.local, attribute, value, create=True)


class DeferredErrorLogTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		frappe.cache.delete_value(install._DORMANT_ADVISORY_KEY)
		self.addCleanup(frappe.cache.delete_value, install._DORMANT_ADVISORY_KEY)

	def test_each_log_a_rollback_would_discard_is_deferred(self):
		sites = (
			(
				"passkeys: extend_bootinfo failed",
				lambda: boot.extend_bootinfo(frappe._dict()),
				[_raising(boot, "dormant")],
			),
			(
				"passkeys: login-page website_context failed",
				lambda: login_page.website_context(frappe._dict()),
				[_raising(install, "dormant")],
			),
			(
				"passkeys: portal-nudge website_context failed",
				lambda: portal_nudge.website_context(frappe._dict()),
				[_raising(install, "dormant")],
			),
			(
				"passkeys: sudo-window clear failed",
				session.clear_logged_out_sudo_window,
				[
					patch.dict(frappe.local.flags, passkeys_logout_sid="ended"),
					_raising(state, "clear_sudo_window"),
				],
			),
			(
				"passkeys: ended-session check failed",
				session.drop_ended_session,
				[
					_local("session_obj", SimpleNamespace(sid="signed-in")),
					_local("request", SimpleNamespace(after_response=set())),
					_raising(session, "get_stored_session_id"),
				],
			),
			(
				"passkeys: login-lock check failed",
				lambda: passkey._require_login_attempt_allowed("Administrator"),
				[_raising(auth, "get_login_attempt_tracker")],
			),
			(
				"passkeys: login-failure tracking failed",
				lambda: passkey._track_verify_failure("Administrator"),
				[_raising(auth, "get_login_attempt_tracker")],
			),
			(
				"passkeys: request host not in configured origins",
				lambda: ceremony.enforce_request_host([]),
				[_local("request", SimpleNamespace(headers={"Origin": "https://evil.example.net"}))],
			),
			(
				"passkeys: dormant — core serves passkeys natively",
				install.dormant,
				[patch.object(install, "is_core_native", return_value=True)],
			),
		)
		for title, call, patches in sites:
			with self.subTest(title), ExitStack() as stack:
				for each in patches:
					stack.enter_context(each)
				log_error = stack.enter_context(patch.object(frappe, "log_error"))
				with suppress(frappe.AuthenticationError):
					call()
				deferred = [
					logged.kwargs.get("defer_insert")
					for logged in log_error.call_args_list
					if logged.kwargs.get("title") == title
				]
				self.assertEqual(deferred, [True])
