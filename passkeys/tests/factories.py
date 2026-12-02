# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Shared row and input factories for the test battery. Not a test module."""

import base64
import hashlib
import secrets

import frappe
from frappe.utils.password import update_password

from passkeys.tests.committed_state import delete_fixture


def sign_in(user: str) -> None:
	"""Act as ``user`` in a browser session. ``frappe.set_user`` alone leaves ``sid`` equal
	to the user — the shape of a token-authenticated request, which passkey management
	refuses — so give the session a fresh random sid, as a real login does."""
	frappe.set_user(user)
	frappe.session.sid = frappe.generate_hash()


def make_user(testcase=None, *, password=None, roles=(), **fields) -> str:
	"""Insert a ``passkey-test-…`` User; with ``testcase``, delete it after the test."""
	email = f"passkey-test-{frappe.generate_hash(length=8)}@example.com"
	user = frappe.get_doc(
		{
			"doctype": "User",
			"email": email,
			"first_name": "Passkey",
			"last_name": "Test",
			"send_welcome_email": 0,
			**fields,
		}
	)
	user.flags.no_welcome_mail = True
	user.insert(ignore_permissions=True)
	if password:
		update_password(user.name, password)
	if roles:
		user.add_roles(*roles)
	if testcase:
		testcase.addCleanup(delete_test_user, user.name)
	return user.name


def delete_test_user(user: str) -> None:
	"""Delete a test user if it is still there, with core's ``__2fa`` defaults keyed on it.
	The User delete cascade owns the app's ``__passkeys`` defaults."""
	frappe.db.delete("DefaultValue", {"parent": "__2fa", "defkey": ["like", f"{user}_%"]})
	if frappe.db.exists("User", user):
		delete_fixture("User", user, force=1, ignore_permissions=True)


def make_credential(user: str, **overrides):
	raw_id = secrets.token_bytes(32)
	doc = frappe.get_doc(
		{
			"doctype": "WebAuthn Credential",
			"user": user,
			"label": "Test Passkey",
			"rp_id": "example.com",
			"credential_id": base64.urlsafe_b64encode(raw_id).rstrip(b"=").decode(),
			"credential_id_sha256": hashlib.sha256(raw_id).hexdigest(),
			"public_key": base64.urlsafe_b64encode(secrets.token_bytes(77)).rstrip(b"=").decode(),
			**overrides,
		}
	)
	doc.insert(ignore_permissions=True)
	return doc


def make_handle(user: str, **overrides):
	doc = frappe.get_doc(
		{
			"doctype": "WebAuthn User Handle",
			"user": user,
			"handle": base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode(),
			**overrides,
		}
	)
	doc.insert(ignore_permissions=True)
	return doc


TOO_DEEP = 200_000  # nesting levels past what Python's JSON parser and encoder handle


def make_too_deep_json() -> str:
	"""A JSON array nested ``TOO_DEEP`` levels: ``json.loads`` raises RecursionError on it."""
	return "[" * TOO_DEEP + "]" * TOO_DEEP


def make_too_deep_mapping() -> dict:
	"""A dict nested ``TOO_DEEP`` levels, as a parsed request body could carry: ``json.dumps``
	raises RecursionError on it."""
	value = {}
	for _level in range(TOO_DEEP):
		value = {"a": value}
	return value
