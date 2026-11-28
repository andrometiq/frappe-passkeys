# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""The deterministic-cookie ``after_request`` hook: inert on production sites (flag absent or
"0"), and on UI-test sites it drops only stale sid re-seeds."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import frappe

from passkeys.cookie_determinism import strip_stale_sid_reseed

FLAG = "passkeys_deterministic_test_cookies"


class StripStaleSidReseedTest(unittest.TestCase):
	def _pending_sid_after_hook(self, flag, pending: str, arrived: str):
		"""Run the hook on a response about to re-seed ``pending`` for a request that arrived
		with sid ``arrived``; return the sid it leaves pending (None when dropped)."""
		cookies = {"sid": {"value": pending}}
		request = SimpleNamespace(cookies={"sid": arrived})
		with (
			patch.dict(frappe.local.conf, {} if flag is None else {FLAG: flag}),
			patch.object(frappe.local, "cookie_manager", SimpleNamespace(cookies=cookies), create=True),
		):
			if flag is None:
				frappe.local.conf.pop(FLAG, None)  # CI's site sets the flag
			strip_stale_sid_reseed(request=request)
		return cookies.get("sid", {}).get("value")

	def test_flag_absent_keeps_the_sid_reseed(self):
		self.assertEqual(self._pending_sid_after_hook(None, "abc", "abc"), "abc")

	def test_string_zero_flag_counts_as_off(self):
		self.assertEqual(self._pending_sid_after_hook("0", "abc", "abc"), "abc")

	def test_flag_on_drops_an_idempotent_reseed(self):
		self.assertIsNone(self._pending_sid_after_hook(1, "abc", "abc"))

	def test_flag_on_drops_a_stale_guest_downgrade(self):
		self.assertIsNone(self._pending_sid_after_hook(1, "Guest", "abc"))

	def test_flag_on_keeps_a_genuine_login(self):
		self.assertEqual(self._pending_sid_after_hook(1, "new", "Guest"), "new")
