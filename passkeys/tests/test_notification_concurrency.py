# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Concurrency coverage for incapable-advisory delivery and its durable marker."""

import queue
import threading
import traceback
from unittest.mock import patch

import frappe

from passkeys import notifications
from passkeys.install import DEFAULTS_PARENT
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import IntegrationTestCase, activity_log_count
from passkeys.tests.factories import make_user


class IncapableNotificationConcurrencyTest(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.user = make_user()
		self.site = frappe.local.site
		self.sites_path = frappe.local.sites_path
		frappe.db.commit()  # independent workers must see the shared User lock row

	def tearDown(self):
		super().tearDown()
		frappe.set_user("Administrator")
		frappe.db.delete(
			"DefaultValue",
			{"parent": DEFAULTS_PARENT, "defkey": notifications.incapable_notify_key(self.user)},
		)
		delete_fixture("User", self.user, force=1, ignore_permissions=True, delete_permanently=True)
		frappe.db.commit()

	def _marker(self):
		return frappe.db.get_value(
			"DefaultValue",
			{"parent": DEFAULTS_PARENT, "defkey": notifications.incapable_notify_key(self.user)},
			"defvalue",
		)

	def test_concurrent_first_reports_send_one_advisory(self):
		barrier = threading.Barrier(2)
		outcomes = queue.Queue()
		first_send_started = threading.Event()
		release_first_send = threading.Event()
		second_send_started = threading.Event()
		send_count = 0
		send_count_lock = threading.Lock()

		def sendmail(**_kwargs):
			nonlocal send_count
			with send_count_lock:
				send_count += 1
				call_number = send_count
			if call_number == 1:
				first_send_started.set()
				release_first_send.wait(timeout=5)
			else:
				second_send_started.set()

		def report():
			frappe.init(self.site, sites_path=self.sites_path)
			frappe.connect()
			try:
				frappe.db.rollback()
				# Establish an absent-marker snapshot before the race. The production
				# check must be a locking read after the User lock, not this stale view.
				frappe.db.get_value(
					"DefaultValue",
					{"parent": DEFAULTS_PARENT, "defkey": notifications.incapable_notify_key(self.user)},
					"defvalue",
				)
				barrier.wait(timeout=10)
				notifications.record_enforcement_incapable(self.user)
				frappe.db.commit()
				outcomes.put("success")
			except frappe.QueryDeadlockError:
				frappe.db.rollback()
				outcomes.put("rolled back")
			except Exception as exc:
				frappe.db.rollback()
				outcomes.put(f"error: {exc!r}\n{traceback.format_exc()}")
			finally:
				frappe.destroy()

		with (
			patch.object(notifications, "_activity_log"),
			patch.object(notifications, "_system_manager_emails", return_value=["mgr@example.com"]),
			patch("frappe.sendmail", side_effect=sendmail),
		):
			threads = [threading.Thread(target=report) for _ in range(2)]
			for thread in threads:
				thread.start()
			first_started = first_send_started.wait(timeout=10)
			if first_started:
				second_send_started.wait(timeout=1)
			release_first_send.set()
			for thread in threads:
				thread.join(timeout=20)

		self.assertTrue(first_started, "first advisory did not start")
		self.assertFalse(any(thread.is_alive() for thread in threads), "notification race deadlocked")
		results = sorted(outcomes.get_nowait() for _thread in threads)
		# Under MariaDB 11.8's snapshot isolation the later report's locking read of the mark the
		# earlier one committed fails as a conflict: that request fails whole, sending nothing.
		self.assertIn(results, (["success", "success"], ["rolled back", "success"]), results)
		self.assertEqual(send_count, 1)
		self.assertIsNotNone(self._marker())

	def _delete_reports(self, users):
		"""Commit-clean what the workers committed: the marks, the audit rows (on Frappe develop the
		Activity Log is not a table) and the users."""
		frappe.db.delete(
			"DefaultValue",
			{
				"parent": DEFAULTS_PARENT,
				"defkey": ["in", [notifications.incapable_notify_key(u) for u in users]],
			},
		)
		if not frappe.get_meta("Activity Log").is_virtual:
			frappe.db.delete("Activity Log", {"user": ["in", users]})
		for user in users:
			delete_fixture("User", user, force=1, ignore_permissions=True, delete_permanently=True)
		frappe.db.commit()

	def test_two_users_reporting_at_once_lose_nothing(self):
		"""Two users' first reports lock the same index gap before writing their marks, which can
		deadlock. A report the database rolled back fails as a whole; neither answers as recorded
		without its audit row, advisory and mark."""
		prefix = f"passkey-test-deadlock-{frappe.generate_hash(length=8)}"
		users = [make_user(email=f"{prefix}-{letter}@example.com") for letter in "ab"]
		self.addCleanup(self._delete_reports, users)
		frappe.db.commit()  # the workers' audit rows link to them
		barrier = threading.Barrier(2)
		outcomes = queue.Queue()
		check = notifications._incapable_notified_recently

		def check_then_wait(user):
			recently = check(user)
			barrier.wait(timeout=10)  # both hold their gap locks before either writes
			return recently

		def report(user):
			frappe.init(self.site, sites_path=self.sites_path)
			frappe.connect()
			try:
				if frappe.db.sql("show variables like 'innodb_snapshot_isolation'"):
					frappe.db.sql("set session innodb_snapshot_isolation = OFF")
				frappe.db.rollback()
				notifications.record_enforcement_incapable(user)
				frappe.db.commit()
				outcomes.put((user, "success"))
			except frappe.QueryDeadlockError:
				frappe.db.rollback()
				outcomes.put((user, "deadlock"))
			except Exception as exc:
				frappe.db.rollback()
				outcomes.put((user, f"error: {exc!r}\n{traceback.format_exc()}"))
			finally:
				frappe.destroy()

		with (
			patch.object(notifications, "_incapable_notified_recently", check_then_wait),
			patch.object(notifications, "_system_manager_emails", return_value=["mgr@example.com"]),
			patch("frappe.sendmail") as sendmail,
		):
			threads = [threading.Thread(target=report, args=(user,)) for user in users]
			for thread in threads:
				thread.start()
			for thread in threads:
				thread.join(timeout=30)

		self.assertFalse(any(thread.is_alive() for thread in threads), "the reports hung")
		frappe.db.rollback()  # read what the workers committed
		outcomes = dict(outcomes.get_nowait() for _thread in threads)
		mailed = " ".join(sent.kwargs["message"] for sent in sendmail.call_args_list)
		for user in users:
			rows = (
				activity_log_count({"user": user, "content": "passkeys:enforce_incapable_device"}),
				bool(
					frappe.db.get_value(
						"DefaultValue",
						{"parent": DEFAULTS_PARENT, "defkey": notifications.incapable_notify_key(user)},
					)
				),
			)
			with self.subTest(user=user, outcome=outcomes[user][:40]):
				self.assertIn(outcomes[user], ("success", "deadlock"))
				if outcomes[user] == "success":
					self.assertEqual(rows, (1, True))
					self.assertIn(user, mailed)
				else:
					self.assertEqual(rows, (0, False))

	def test_send_failure_leaves_no_marker_and_a_later_report_retries(self):
		with (
			patch.object(notifications, "_activity_log"),
			patch.object(notifications, "_system_manager_emails", return_value=["mgr@example.com"]),
			patch("frappe.log_error"),
			patch("frappe.sendmail", side_effect=[RuntimeError("mail unavailable"), None]) as sendmail,
		):
			notifications.record_enforcement_incapable(self.user)
			self.assertIsNone(self._marker())
			notifications.record_enforcement_incapable(self.user)
		self.assertEqual(sendmail.call_count, 2)
		self.assertIsNotNone(self._marker())

	def test_no_managers_leaves_no_marker_and_a_later_report_retries(self):
		with (
			patch.object(notifications, "_activity_log"),
			patch.object(
				notifications,
				"_system_manager_emails",
				side_effect=[[], ["mgr@example.com"]],
			),
			patch("frappe.sendmail") as sendmail,
		):
			notifications.record_enforcement_incapable(self.user)
			self.assertIsNone(self._marker())
			notifications.record_enforcement_incapable(self.user)
		self.assertEqual(sendmail.call_count, 1)
		self.assertIsNotNone(self._marker())
