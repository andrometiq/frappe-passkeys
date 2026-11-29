# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import secrets
from unittest.mock import patch

import frappe
from frappe.utils import set_request

from passkeys import ceremony, request_security, state
from passkeys.tests.compat import IntegrationTestCase


class RequestSecurityTest(IntegrationTestCase):
	def test_identifier_preserves_non_email_case(self):
		for raw, expected in (
			(" Administrator ", "Administrator"),
			("MixedAlias", "MixedAlias"),
			(" A@EXAMPLE.COM ", "a@example.com"),
		):
			self.assertEqual(request_security.normalize_login_identifier(raw), expected)

	def test_guest_ceremony_endpoints_are_limited_per_ip(self):
		"""Each guest ceremony leg refuses the call past its limit, and only for that IP: an
		attacker exhausting their own bucket does not spend a victim's on another address."""
		from passkeys import passkey

		for attribute in ("request", "request_ip", "form_dict"):
			self.addCleanup(setattr, frappe.local, attribute, getattr(frappe.local, attribute, None))
		endpoints = (
			(passkey.verify_login, ("state", {}), 10),
			(passkey.complete_uv_setup, ("setup", "password"), 5),
			(passkey.login_with_password, ("someone@example.com", "password"), 60),
			(passkey.verify_second_factor, ("state", {}), 60),
			(passkey.fallback_to_otp, ("state",), 5),
		)
		modes_off = frappe._dict(login_with_passkey=0, passkey_as_second_factor=0)
		with patch("frappe.get_cached_doc", return_value=modes_off):
			for endpoint, arguments, limit in endpoints:
				with self.subTest(endpoint=endpoint.__name__):
					set_request(method="POST", path=f"/api/method/passkeys.passkey.{endpoint.__name__}")
					frappe.local.request_ip = frappe.generate_hash(length=12)
					for _ in range(limit):
						self._form(endpoint, usr=frappe.generate_hash(length=8))
						with self.assertRaises(frappe.AuthenticationError):
							endpoint(*arguments)
					self._form(endpoint, usr=frappe.generate_hash(length=8))
					with self.assertRaises(frappe.RateLimitExceededError):
						endpoint(*arguments)
					frappe.local.request_ip = frappe.generate_hash(length=12)
					with self.assertRaises(frappe.AuthenticationError):
						endpoint(*arguments)

	def _form(self, endpoint, **values):
		frappe.local.form_dict = frappe._dict(cmd=f"passkeys.passkey.{endpoint.__name__}", **values)

	def test_second_factor_password_leg_counts_each_login_name_per_address(self):
		"""One account's retries stop at 10 a minute per address, whatever its case or spacing,
		and the refused ones spend none of the address's limit: a colleague still signs in."""
		from passkeys import passkey

		for attribute in ("request", "request_ip", "form_dict"):
			self.addCleanup(setattr, frappe.local, attribute, getattr(frappe.local, attribute, None))
		set_request(method="POST", path="/api/method/passkeys.passkey.login_with_password")
		prefix = _random_ipv6_prefix()
		addresses = {"ipv4": [_random_ipv4()] * 2, "ipv6 /64": [f"{prefix}::1", f"{prefix}::2"]}
		with patch("frappe.get_cached_doc", return_value=frappe._dict(passkey_as_second_factor=0)):
			for label, (address, neighbour) in addresses.items():
				with self.subTest(address=label):
					frappe.local.request_ip = address
					for _ in range(10):
						self._form(passkey.login_with_password, usr="a@example.com")
						with self.assertRaises(frappe.AuthenticationError):
							passkey.login_with_password("a@example.com", "password")
					frappe.local.request_ip = neighbour
					for _ in range(60):
						self._form(passkey.login_with_password, usr=" A@Example.COM ")
						with self.assertRaises(frappe.RateLimitExceededError):
							passkey.login_with_password(" A@Example.COM ", "password")
					for usr in ("b@example.com", "\ud800"):
						self._form(passkey.login_with_password, usr=usr)
						with self.assertRaises(frappe.AuthenticationError):
							passkey.login_with_password(usr, "password")

	def test_a_login_name_spray_from_one_address_meets_the_address_limit(self):
		"""Distinct login names from one IPv4 address, or from addresses rotated inside one IPv6
		/64, share the address's 60 a minute: the per-name count never lifts the address limit. The
		calls carry no, an empty or a zero ``cmd`` (an /api/v2 call sets none): v15's core limit keys
		on ``cmd``, so only the app's own address counter holds them to 60."""
		from passkeys import passkey

		for attribute in ("request", "request_ip", "form_dict"):
			self.addCleanup(setattr, frappe.local, attribute, getattr(frappe.local, attribute, None))
		set_request(method="POST", path="/api/method/passkeys.passkey.login_with_password")
		ipv4, prefix = _random_ipv4(), _random_ipv6_prefix()
		cmds = ({}, {"cmd": ""}, {"cmd": 0})
		sprays = {
			"ipv4": ([ipv4] * 61, _random_ipv4()),
			"ipv6 /64": ([f"{prefix}::{index:x}" for index in range(1, 62)], f"{_random_ipv6_prefix()}::1"),
		}
		with patch("frappe.get_cached_doc", return_value=frappe._dict(passkey_as_second_factor=0)):
			for label, (addresses, other_address) in sprays.items():
				with self.subTest(spray=label):
					for index, address in enumerate(addresses[:60]):
						frappe.local.request_ip = address
						frappe.local.form_dict = frappe._dict(
							usr=frappe.generate_hash(length=10), **cmds[index % 3]
						)
						with self.assertRaises(frappe.AuthenticationError):
							passkey.login_with_password("someone", "password")
					frappe.local.request_ip = addresses[60]
					frappe.local.form_dict = frappe._dict(usr=frappe.generate_hash(length=10))
					with self.assertRaises(frappe.RateLimitExceededError):
						passkey.login_with_password("someone", "password")
					frappe.local.request_ip = other_address
					with self.assertRaises(frappe.AuthenticationError):
						passkey.login_with_password("someone", "password")

	def test_two_ports_of_one_address_share_its_count(self):
		"""Some gateways forward ``IP:port`` (core takes X-Forwarded-For verbatim), a new port per
		connection: ``a.b.c.d:port`` and ``[v6]:port`` count as the address, so a new port doesn't
		start a new count, and the value is no 500."""
		from passkeys import passkey

		for attribute in ("request", "request_ip", "form_dict"):
			self.addCleanup(setattr, frappe.local, attribute, getattr(frappe.local, attribute, None))
		set_request(method="POST", path="/api/method/passkeys.passkey.begin_login")
		frappe.local.form_dict = frappe._dict(cmd="passkeys.passkey.begin_login")
		ipv4, prefix = _random_ipv4(), _random_ipv6_prefix()
		ports = {
			"ipv4": (f"{ipv4}:1024", f"{ipv4}:2048"),
			"ipv6": (f"[{prefix}::1]:443", f"[{prefix}::1]:8443"),
		}
		with patch("frappe.get_cached_doc", return_value=frappe._dict(login_with_passkey=0)):
			for label, addresses in ports.items():
				with self.subTest(address=label):
					for index in range(30):
						frappe.local.request_ip = addresses[index % 2]
						self.assertFalse(passkey.begin_login()["enabled"])
					with self.assertRaises(frappe.RateLimitExceededError):
						passkey.begin_login()

	def test_a_port_is_dropped_from_the_counted_address_and_a_bare_ipv6_is_kept(self):
		for raw, expected in (
			("198.51.100.7:8080", "198.51.100.7"),
			("[2001:db8::1]:443", "2001:db8::1"),
			("[2001:db8::1]", "2001:db8::1"),
			("2001:db8::1", "2001:db8::1"),
			("2001:db8::8080", "2001:db8::8080"),
			("::ffff:198.51.100.7", "::ffff:198.51.100.7"),
			("198.51.100.7", "198.51.100.7"),
		):
			with self.subTest(address=raw):
				self.assertEqual(request_security._address_without_port(raw), expected)

	def test_a_long_forwarded_address_makes_a_short_login_name_key(self):
		"""The per-name key hashes the address with the name, so a long forwarded value can't make
		each call write a key kilobytes long."""
		from passkeys import passkey

		for attribute in ("request", "request_ip", "form_dict"):
			self.addCleanup(setattr, frappe.local, attribute, getattr(frappe.local, attribute, None))
		set_request(method="POST", path="/api/method/passkeys.passkey.login_with_password")
		frappe.local.request_ip = "x" * 2000
		self._form(passkey.login_with_password, usr="a@example.com")
		with (
			patch("frappe.get_cached_doc", return_value=frappe._dict(passkey_as_second_factor=0)),
			patch.object(request_security.state, "bump_counter", wraps=state.bump_counter) as bump,
			self.assertRaises(frappe.AuthenticationError),
		):
			passkey.login_with_password("a@example.com", "password")
		name_key = bump.call_args_list[0].args[0]
		self.addCleanup(state.clear_counter, name_key)
		self.assertLess(len(name_key.encode()), 200)

	def test_ipv6_rotation_hits_shared_limit_without_changing_audit_ip(self):
		self.addCleanup(setattr, frappe.local, "request_ip", getattr(frappe.local, "request_ip", None))
		self.addCleanup(setattr, frappe.local, "form_dict", frappe.local.form_dict)
		set_request(method="POST", path="/api/method/passkeys.passkey.begin_login")
		frappe.local.form_dict = frappe._dict(cmd="passkeys.passkey.begin_login")
		prefix = "2001:db8:" + format(secrets.randbits(16) or 1, "x")
		key = f"{state.RATE_LIMIT_PREFIX}passkeys.passkey.begin_login:{prefix}:1::/64"
		self.addCleanup(state.clear_counter, key)
		self.addCleanup(state.clear_counter, key.replace(":1::/64", ":2::/64"))
		for suffix in [f"1::{index:x}" for index in range(1, 31)] + ["2::1"]:
			self.addCleanup(
				frappe.cache.delete,
				frappe.cache.make_key(f"rl:passkeys.passkey.begin_login:{prefix}:{suffix}"),
			)
		from passkeys import passkey

		with patch("frappe.get_cached_doc", return_value=frappe._dict(login_with_passkey=0)):
			for index in range(1, 31):
				frappe.local.request_ip = f"{prefix}:1::{index:x}"
				self.assertFalse(passkey.begin_login()["enabled"])
			frappe.local.request_ip = f"{prefix}:1::ffff"
			with self.assertRaises(frappe.RateLimitExceededError):
				passkey.begin_login()
			self.assertEqual(ceremony.request_ip(), f"{prefix}:1::ffff")
			frappe.local.request_ip = f"{prefix}:2::1"
			self.assertFalse(passkey.begin_login()["enabled"])


def _random_ipv4() -> str:
	return f"10.{secrets.randbits(8)}.{secrets.randbits(8)}.{secrets.randbits(8)}"


def _random_ipv6_prefix() -> str:
	return f"2001:db8:{secrets.randbits(16):x}:{secrets.randbits(16):x}"
