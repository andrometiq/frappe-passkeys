# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""RP ID / origin policy and the UV / sign-count / BE-BS matrices (folds into
``frappe/passkey.py``). RP/origin validation happens at settings-save time from pinned
configuration, never on a guest-request path and never from ``Host``/``X-Forwarded-*``
headers."""

import importlib.util
import json
import re
import subprocess
import sys
import unicodedata
from urllib.parse import urlsplit

import frappe
from frappe import _
from frappe.utils import cint, escape_html

LOCALHOST_HOSTS = ("localhost", "127.0.0.1")
RP_SETTINGS_FIELDS = ("passkey_rp_id", "passkey_origins", "passkey_app_origins")
WEBAUTHN_IMPORT_TIMEOUT = 30
WEBAUTHN_IMPORT_STDERR_LIMIT = 4096


def webauthn_available() -> bool:
	return importlib.util.find_spec("webauthn") is not None


def validate_webauthn_importable() -> None:
	"""Refuse enablement unless the full ceremony engine imports, in a child process so
	crypto never loads into the serving worker."""
	try:
		# Fixed engine import with the bench interpreter; no request-derived arguments, no shell.
		result = subprocess.run(  # nosemgrep: frappe-subprocess-exec
			[sys.executable, "-c", "import passkeys.engine"],
			stdin=subprocess.DEVNULL,
			stdout=subprocess.DEVNULL,
			stderr=subprocess.PIPE,
			check=False,
			shell=False,
			timeout=WEBAUTHN_IMPORT_TIMEOUT,
		)
	except subprocess.TimeoutExpired as exc:
		_raise_webauthn_import_error(
			_("the dependency check timed out after {0} seconds").format(WEBAUTHN_IMPORT_TIMEOUT),
			exc.stderr,
		)
	except OSError as exc:
		_raise_webauthn_import_error(_("the Python child process could not start: {0}").format(str(exc)))
	if result.returncode:
		_raise_webauthn_import_error(
			_("the dependency check exited with status {0}").format(result.returncode), result.stderr
		)


def _raise_webauthn_import_error(reason: str, stderr=None) -> None:
	detail = _stderr_tail(stderr)
	message = _(
		"Cannot enable passkeys because the WebAuthn dependencies could not be imported: {0}."
	).format(reason)
	if detail:
		message += " " + _("Error output: {0}").format(detail)
	frappe.throw(message)


def _stderr_tail(stderr: bytes | None) -> str:
	return (stderr or b"")[-WEBAUTHN_IMPORT_STDERR_LIMIT:].decode("utf-8", errors="replace").strip()


def resolve_rp_id(settings) -> str | None:
	"""Explicit ``passkey_rp_id``, else the exact host of ``host_name`` — never a derived parent
	domain; widening is an explicit admin setting. That host is the site origin's
	(:func:`configured_site_origin`), else, for a ``host_name`` with a path or a user name, the host
	it names, as 15.0.10 and 16.0.10 read it (its origin stays untrusted). Both go through
	:func:`canonical_host`, so a stored value that isn't a host name, or a ``host_name`` with a tab
	inside, a bracketed host, a backslash before its path or a bad port, turns passkeys off
	(``None``) instead of raising on a read path."""
	explicit = normalize_rp_id(settings.get("passkey_rp_id"))
	if explicit:
		return canonical_host(explicit)
	origin = configured_site_origin()
	raw = _host_name_config()
	if not origin and raw and not any(char in "\t\r\n" for char in raw):  # urlsplit drops these
		try:
			netloc = urlsplit(raw if "//" in raw else "//" + raw).netloc
		except ValueError:
			return None
		if "\\" in netloc:  # a browser reads it as "/", so the host it names ends there
			return None
		origin = canonical_web_origin("https://" + netloc.rpartition("@")[2])
	return urlsplit(origin).hostname if origin else None


def _host_name_config() -> str:
	"""``host_name`` from site config, trimmed; a value that isn't text counts as unset."""
	host_name = frappe.conf.get("host_name")
	return host_name.strip() if isinstance(host_name, str) else ""


def validate_rp_id_shape(rp_id) -> None:
	"""Save-time check of ``passkey_rp_id``: blank (``host_name`` decides) or a host name. The
	message doesn't echo the value, which may be markup."""
	rp_id = normalize_rp_id(rp_id)
	if rp_id and not canonical_host(rp_id):
		frappe.throw(
			_(
				"Passkey RP ID must be a bare host name such as example.com, with no scheme, port or path, and not an IP address or a wildcard. Type a name with ß, ς or a zero-width joiner in its xn-- form."
			)
		)


def is_in_rp_scope(host: str, rp_id: str) -> bool:
	return host == rp_id or host.endswith("." + rp_id)


def resolve_origins(settings, rp_id: str) -> list[str]:
	"""The exact trusted web origins: ``host_name``'s origin when it is inside ``rp_id``,
	plus each listed one a save would accept, so a line a config change made invalid is
	never trusted. An RP ID is a credential scope, never an origin."""
	configured = resolve_site_origin(rp_id)
	origins = [configured] if configured else []
	for line in origin_lines(settings):
		origin = canonical_web_origin(line)
		if origin_error(line, rp_id) is None and origin not in origins:
			origins.append(origin)
	return origins


def origin_lines(settings) -> list[str]:
	"""The Passkey Origins lines as typed, trimmed, blank lines left out."""
	return [line.strip() for line in (settings.get("passkey_origins") or "").splitlines() if line.strip()]


_HOST_RE = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*\.?")
# A browser's URL parser reads a host whose last label is a number as an IPv4 address.
_NUMBER_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")
# Python's IDNA 2003 codec maps sharp s and final sigma and drops the zero-width joiners, which a
# browser keeps (UTS-46's deviations), so the name would be another domain.
_IDNA_DEVIATIONS = "\u00df\u03c2\u200c\u200d"


def _fold_capital_sigma(text: str) -> str:
	"""Python lower-cases a capital sigma (U+03A3) with no letter after it to the final ς, a
	deviation; a browser maps it to U+03C3. Fold it first, wherever host text is lower-cased."""
	return text.replace("\u03a3", "\u03c3")


def canonical_host(raw: str) -> str | None:
	"""``raw`` as a lower-case ASCII host name (an international one in its ``xn--`` form),
	or ``None`` for an IP address other than 127.0.0.1, a character no host name has (markup
	included), an empty label, or a deviation character, which must be typed in the ``xn--``
	form. The RP ID and the origins share it, so they agree."""
	raw = _fold_capital_sigma(raw)
	normalized = unicodedata.normalize("NFKC", raw)
	if any(char in "/?#@:" for char in normalized):  # as urlsplit refuses
		return None
	if any(char in _IDNA_DEVIATIONS for char in normalized.lower()):
		return None
	try:
		host = raw.encode("idna").decode("ascii").lower()
	except UnicodeError:
		return None
	last_label = host.removesuffix(".").rpartition(".")[2]
	if host != "127.0.0.1" and (not _HOST_RE.fullmatch(host) or _NUMBER_RE.fullmatch(last_label)):
		return None
	return host


def canonical_web_origin(raw: str) -> str | None:
	"""The browser-canonical ``scheme://host[:port]`` form (lower case, default port
	dropped, as in ``clientDataJSON.origin``), or ``None``. A tab or line break inside it is
	refused, as in the RP ID, though urlsplit would drop it."""
	raw = _fold_capital_sigma((raw or "").strip())
	if not raw or any(char in "\t\r\n" for char in raw):
		return None
	try:
		parts = urlsplit(raw)
	except ValueError:
		return None
	if (
		parts.scheme.lower() not in ("http", "https")
		or not parts.hostname
		or parts.username
		or parts.password
		or parts.path
		or parts.query
		or parts.fragment
	):
		return None
	try:
		port = parts.port
	except ValueError:
		return None
	host = canonical_host(parts.hostname)
	if "[" in parts.netloc or not host:  # urlsplit drops an IP literal's brackets
		return None
	scheme = parts.scheme.lower()
	if port == (443 if scheme == "https" else 80):
		port = None
	return f"{scheme}://{host}{f':{port}' if port else ''}"


def configured_site_origin() -> str | None:
	"""The origin of the trusted ``host_name`` setting. Spaces around it and one trailing slash
	(``https://erp.example.com/``, ``example.com /``) are tolerated; any other path is refused."""
	raw = _host_name_config()
	if not raw:
		return None
	if "//" not in raw:
		raw = "https://" + raw
	if raw.endswith("/") and "?" not in raw and "#" not in raw:  # the slash ends the path
		raw = raw[:-1]
	return canonical_web_origin(raw)


def resolve_site_origin(rp_id: str) -> str | None:
	"""``host_name``'s origin, only when it falls within the RP scope."""
	configured = configured_site_origin()
	if not configured:
		return None
	return configured if is_in_rp_scope(urlsplit(configured).hostname or "", rp_id) else None


def validate_origins(settings, rp_id: str | None) -> None:
	"""Save-time shape/HTTPS validation of ``host_name``'s origin and of each line as typed, plus
	RP scope when one resolves."""
	site_origin = resolve_site_origin(rp_id) if rp_id else None
	origins = ([site_origin] if site_origin else []) + origin_lines(settings)
	if rp_id and not origins:
		frappe.throw(
			_(
				"Configure at least one exact passkey origin or set this site's host_name within the RP ID scope."
			)
		)
	for origin in origins:
		if error := origin_error(origin, rp_id):
			frappe.throw(error)


def origin_error(origin: str, rp_id: str | None) -> str | None:
	"""The refusal for one origin line, or ``None``. It echoes the line escaped: msgprint renders HTML."""
	canonical = canonical_web_origin(origin)
	shown = escape_html(origin)
	if not canonical:
		return _(
			"Invalid passkey origin {0}: write each origin as scheme://host[:port] on its own line, with no path, where the host is a host name such as login.example.com, not an IP address or a wildcard. Type a host with ß, ς or a zero-width joiner in its xn-- form."
		).format(shown)
	parts = urlsplit(canonical)
	host = (parts.hostname or "").lower()
	if parts.scheme != "https":
		if not (parts.scheme == "http" and _is_dev_localhost(host)):
			return _(
				"Passkey origin {0} must use HTTPS (http is allowed only for localhost while developer mode is on)"
			).format(shown)
	if rp_id and not is_in_rp_scope(host, rp_id):
		return _(
			"Origin {0} cannot use RP ID {1}: its host must equal the RP ID or be a subdomain of it. Serving multiple unrelated domains requires Related Origin Requests, which is deferred."
		).format(shown, rp_id)
	return None


def _is_dev_localhost(host: str) -> bool:
	return bool(frappe.conf.get("developer_mode")) and host in LOCALHOST_HOSTS


def lock_system_setting(fieldname: str) -> int:
	"""Lock one System Settings field and return its latest committed integer value (a
	plain read can return the transaction's stale snapshot). The floor validators take the
	Passkey Settings lock first, then these rows."""
	rows = frappe.db.sql(
		"""select `value` from `tabSingles`
		where `doctype` = %s and `field` = %s
		for update""",
		("System Settings", fieldname),
	)
	return cint(rows[0][0] if rows else 0)


# A native Android app asserts ``android:apk-key-hash:<base64url SHA-256 of the signing
# cert>``. These Trusted App Origins join the engine's ``expected_origin`` list but never
# the web-origin checks. iOS asserts ``https://<rp_id>``, a web origin.
_APK_KEY_HASH_PREFIX = "android:apk-key-hash:"
# SHA-256 is 32 bytes → 43 unpadded base64url characters.
_APK_KEY_HASH_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def app_origins(settings) -> list[str]:
	"""The configured Trusted App Origins, trimmed and de-duplicated."""
	origins: list[str] = []
	for line in (settings.get("passkey_app_origins") or "").splitlines():
		line = line.strip()
		if line and line not in origins:
			origins.append(line)
	return origins


def resolve_expected_origins(settings, rp_id: str) -> list[str]:
	"""The engine's ``expected_origin`` allowlist: the web origins plus each Trusted App Origin
	a save would accept."""
	origins = resolve_origins(settings, rp_id)
	for origin in valid_app_origins(settings):
		if origin not in origins:
			origins.append(origin)
	return origins


def validate_app_origins(settings) -> None:
	"""Save-time shape check: each line is ``android:apk-key-hash:<hash>``, the unpadded
	base64url SHA-256 of Google's Play app-signing certificate (not the upload key)."""
	for line in (settings.get("passkey_app_origins") or "").splitlines():
		origin = line.strip()
		if not origin:
			continue
		if error := app_origin_error(origin):
			frappe.throw(error)


def app_origin_error(origin: str) -> str | None:
	"""The refusal for one Trusted App Origins line, or ``None``. It echoes the line escaped, as
	:func:`origin_error` does."""
	shown = escape_html(origin)
	if not origin.startswith(_APK_KEY_HASH_PREFIX):
		return _(
			"Invalid Trusted App Origin {0}: only android:apk-key-hash:&lt;hash&gt; entries are supported. iOS needs no entry here; configure the exact HTTPS origin asserted by the iOS app under Passkey Origins."
		).format(shown)
	digest = origin[len(_APK_KEY_HASH_PREFIX) :]
	if not _APK_KEY_HASH_RE.match(digest):
		return _(
			"Invalid Trusted App Origin {0}: the hash must be an unpadded base64url SHA-256 of the app-signing certificate (43 characters from A-Z a-z 0-9 - _). Use Google's Play app-signing certificate, not the upload key."
		).format(shown)
	return None


# Wire ``userVerification`` per assertion ceremony. Advisory only: each ceremony enforces
# UV on the verified result, never on the wire string. First factor asks for what it enforces:
# with "preferred", Chrome on Linux skips the PIN and the assertion is refused.
UV_WIRE = {
	"first_factor": "required",
	"second_factor": "discouraged",
	"confirmation": "required",
}

# First-factor UV enforcement outcomes.
UV_SESSION = "session"  # UV=1 ∧ uv_initialized=1 → passwordless session
UV_SETUP = "uv_setup"  # UV=1 ∧ uv_initialized=0 → inline step-up
UV_REJECT = "reject"  # UV=0 → a UV-less assertion never yields a passwordless session


def passwordless_uv_outcome(uv_bit: bool, uv_initialized: bool) -> str:
	"""First-factor gate: passwordless needs UV=1 AND ``uv_initialized`` (L3 §4 — the
	false→true flip needs a second factor)."""
	if not uv_bit:
		return UV_REJECT
	return UV_SESSION if uv_initialized else UV_SETUP


def resident_key_for_flow(flow: str) -> str:
	"""``required`` for an explicit add (a discoverable first factor), ``preferred`` for
	conditional create."""
	return "required" if flow == "explicit" else "preferred"


# Sign-count policy, app-side (the library's own hard-reject is disabled).

SIGN_COUNT_UNCHANGED = "unchanged"  # 0→0 (counter-less / synced authenticator) — pass, store 0
SIGN_COUNT_INCREMENT = "increment"  # new > stored — pass, store new
SIGN_COUNT_REPLAY = "replay"  # new == stored ≠ 0 — ALWAYS reject (not knob-controlled)
SIGN_COUNT_REGRESSION = "regression"  # new < stored — log+flag; reject iff hard-fail knob on


def classify_sign_count(stored: int, asserted: int) -> str:
	"""Classify an asserted counter against the stored one."""
	stored, asserted = int(stored), int(asserted)
	if asserted == 0 and stored == 0:
		return SIGN_COUNT_UNCHANGED
	if asserted > stored:
		return SIGN_COUNT_INCREMENT
	if asserted == stored:  # nonzero equal
		return SIGN_COUNT_REPLAY
	return SIGN_COUNT_REGRESSION  # asserted < stored (incl. asserted 0 while stored > 0)


def sign_count_to_store(stored: int, asserted: int) -> int:
	"""Upward-only: never write the stored counter downward."""
	return int(asserted) if classify_sign_count(stored, asserted) == SIGN_COUNT_INCREMENT else int(stored)


def backup_eligibility_mutated(stored_be: bool, asserted_be: bool) -> bool:
	"""BE is write-once at registration; a changed BE is a clone/forgery signal
	(stricter than spec; the library checks only BS-without-BE)."""
	return bool(stored_be) != bool(asserted_be)


TRANSPORT_RE = re.compile(r"[a-z-]{1,32}")
MAX_TRANSPORTS = 8


def clean_transports(values) -> list[str]:
	"""The browser's transport hints as stored: it sends them unsigned, so only token-shaped
	names (unknown future ones too), once each, at most :data:`MAX_TRANSPORTS`."""
	if not isinstance(values, list):
		return []
	names = [value for value in values if isinstance(value, str) and TRANSPORT_RE.fullmatch(value)]
	return list(dict.fromkeys(names))[:MAX_TRANSPORTS]


def clean_stored_transports(raw) -> str:
	""":func:`clean_transports` on a stored JSON value; one that doesn't parse keeps none."""
	try:
		values = json.loads(raw or "[]")
	except (TypeError, ValueError):
		values = []
	return json.dumps(clean_transports(values))


def normalize_rp_id(value) -> str:
	return _fold_capital_sigma((value or "").strip()).lower()


def valid_web_origins(settings, rp_id: str) -> list[str]:
	return [
		canonical
		for origin in resolve_origins(settings, rp_id)
		if (canonical := canonical_web_origin(origin)) and is_in_rp_scope(urlsplit(canonical).hostname, rp_id)
	]


def get_site_https_origin(settings) -> str | None:
	"""The https origin that serves this site's pages, from pinned configuration only:
	``host_name``'s origin when it is https and inside the RP scope, else the first listed
	https passkey origin."""
	rp_id = resolve_rp_id(settings)
	if not rp_id:
		return None
	return next(
		(origin for origin in valid_web_origins(settings, rp_id) if origin.startswith("https://")), None
	)


def valid_app_origins(settings) -> list[str]:
	return [origin for origin in app_origins(settings) if app_origin_error(origin) is None]


def get_site_rp_id(settings=None) -> str | None:
	if settings is None:
		settings = frappe.get_cached_doc("Passkey Settings")
	rp_id = resolve_rp_id(settings)
	return rp_id if rp_id and (valid_web_origins(settings, rp_id) or valid_app_origins(settings)) else None


def get_login_modes(settings) -> dict:
	"""The login page's mode flags, for the ``/login`` render and ``begin_login``: both off while
	the site has no operational RP."""
	if get_site_rp_id(settings) is None:
		return {"enabled": False, "modes": {"first_factor": False, "second_factor": False}}
	first_factor = bool(cint(settings.login_with_passkey))
	second_factor = bool(cint(settings.passkey_as_second_factor))
	return {
		"enabled": first_factor or second_factor,
		"modes": {"first_factor": first_factor, "second_factor": second_factor},
	}


def read_rp_settings() -> dict:
	settings = frappe.db.get_singles_dict("Passkey Settings")
	return {field: settings.get(field) for field in RP_SETTINGS_FIELDS}


def is_stale(credential_rp_id, site_rp_id) -> bool:
	return not site_rp_id or normalize_rp_id(credential_rp_id) != site_rp_id


def get_rp_scope_problem(settings) -> dict | None:
	if not (cint(settings.get("login_with_passkey")) or cint(settings.get("passkey_as_second_factor"))):
		return None
	rp_id = resolve_rp_id(settings)
	web = valid_web_origins(settings, rp_id) if rp_id else []
	apps = valid_app_origins(settings) if rp_id else []
	site_host = resolve_rp_id({})
	status = "web_works" if web else "app_only" if apps else "off"
	reason = None
	if not rp_id:
		reason = "invalid_rp_id" if normalize_rp_id(settings.get("passkey_rp_id")) else "no_rp_id"
	elif site_host and not is_in_rp_scope(site_host, rp_id):
		reason = "host_outside_rp"
	elif not web and not apps:
		reason = "no_valid_origins"
	return {
		"reason": reason,
		"status": status,
		"rp_id": rp_id,
		"site_host": site_host,
		"suggested_rp_id": site_host,
		"working_origins": web + apps,
	}
