# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Request limits and argument normalization; no crypto imports."""

import hashlib
from functools import wraps
from ipaddress import ip_address, ip_network

import frappe
from frappe import _
from frappe.rate_limiter import rate_limit as core_rate_limit

from passkeys import state


def rate_limit(*, limit: int, seconds: int, identifier_limit: int | None = None):
	"""Count every address in an endpoint-scoped counter of the app's own (an IPv6 address by its /64),
	with core's per-address limit kept as a second layer: on v15 core keys its counter on the request's
	``cmd``, which a caller can leave out or vary. With ``identifier_limit``, each ``usr`` is also
	counted per address: retries of one login name stop at ``identifier_limit`` without spending the
	address's ``limit``, which still caps a user-name spray."""

	def decorate(function):
		limited = core_rate_limit(limit=limit, seconds=seconds)(function)
		counter = f"{state.RATE_LIMIT_PREFIX}{function.__module__}.{function.__name__}"

		@wraps(function)
		def wrapper(*args, **kwargs):
			address = getattr(frappe.local, "request_ip", None)
			if getattr(frappe.local, "request", None) and address:
				address = _address_without_port(address)
				bucket = _ipv6_bucket(address)
				if identifier_limit:
					identifier = str(frappe.form_dict.get("usr") or "").strip().casefold()
					# The address goes into the digest, so a long forwarded value can't lengthen the key.
					name = f"{bucket or address}\0{identifier}".encode(errors="surrogatepass")
					_spend(f"{counter}:{hashlib.sha256(name).hexdigest()}", identifier_limit, seconds)
				_spend(f"{counter}:{bucket or address}", limit, seconds)
			return limited(*args, **kwargs)

		return wrapper

	return decorate


def _address_without_port(address: str) -> str:
	"""Some gateways forward ``a.b.c.d:port`` or ``[v6]:port``, a new port per connection: count the
	address alone. A bare IPv6 address is left whole."""
	if address.startswith("["):
		return address[1:].partition("]")[0]
	host, _colon, port = address.rpartition(":")
	if host and ":" not in host and port.isdigit():
		return host
	return address


def _ipv6_bucket(address: str) -> str | None:
	"""The /64 (or mapped IPv4) an IPv6 client counts under; ``None`` for IPv4 or an unparseable
	value, which counts as itself."""
	if ":" not in address:
		return None
	try:
		parsed = ip_address(address)
	except ValueError:
		return None
	return str(parsed.ipv4_mapped or ip_network(f"{parsed}/64", strict=False))


def _spend(key: str, limit: int, seconds: int) -> None:
	if state.bump_counter(key, seconds) > limit:
		raise frappe.RateLimitExceededError(_("You've hit the rate limit. Please try again shortly."))


def normalize_login_identifier(identifier: str) -> str:
	"""Email IDs are lowercase; preserve core's case-sensitive username aliases."""
	identifier = identifier.strip()
	return identifier.lower() if "@" in identifier else identifier


def parse_boolean(value, label: str) -> bool:
	"""Accept JSON booleans and the documented boolean form values only."""
	if isinstance(value, bool):
		return value
	if type(value) is int and value in (0, 1):
		return bool(value)
	if isinstance(value, str):
		normalized = value.strip().lower()
		if normalized in ("1", "true", "yes", "on"):
			return True
		if normalized in ("0", "false", "no", "off"):
			return False
	frappe.throw(_("{0} must be true or false.").format(label), frappe.ValidationError)
