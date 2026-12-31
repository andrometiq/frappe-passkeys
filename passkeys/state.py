# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Ceremony / sudo / grant / uv-setup state store (folds into ``frappe/passkey.py``).

Every ``passkeys:*`` key uses only raw ``redis.Redis`` operations on the made key
(``frappe.cache`` is a ``redis.Redis``), never the wrapper's ``set_value`` /
``get_value`` / ``delete_value``: they pickle, serve a request-local copy that is stale
after a remote consume, and discard the delete count. Values are JSON. Redis ``ex`` is
the sole expiry authority."""

import hashlib
import json
import time

import frappe
import redis

# Fixed policy; only the sudo window's lifetime is a setting (``passkey_reauth_window``).
CEREMONY_TTL = 300
CONFIRM_CEREMONY_TTL = 180
UV_SETUP_TTL = 180
GRANT_TTL = 180
SETUP_LINK_TTL = 30 * 60
OTP_FALLBACK_TTL = CEREMONY_TTL
PASSWORD_FAILURE_TTL = 900
PASSWORD_FAILURE_LIMIT = 5
SECOND_FACTOR_MAX_ATTEMPTS = 3
# Margin past the longest of the site's and each ended session's own expiry.
ENDED_SESSION_MARGIN = 24 * 60 * 60

CEREMONY_PREFIX = "passkeys:ceremony:"
SUDO_PREFIX = "passkeys:sudo:"
GRANT_PREFIX = "passkeys:grant:"
SETUP_LINK_PREFIX = "passkeys:setup-link:"
UV_SETUP_PREFIX = "passkeys:uvsetup:"
OTP_FALLBACK_PREFIX = "passkeys:otp-fallback:"
PASSWORD_FAILURE_PREFIX = "passkeys:pwfail:"
RATE_LIMIT_PREFIX = "passkeys:ratelimit:"
ENDED_SESSIONS = "passkeys:ended-sessions"

# Guest-ceremony browser binder. Ephemeral cookie; the ceremony record
# stores only sha256(value). Cover the initial second-factor state plus every
# re-armed state before the terminal attempt.
BINDER_COOKIE = "passkey_binder"
BINDER_MAX_AGE = SECOND_FACTOR_MAX_ATTEMPTS * CEREMONY_TTL

_is_cache_error_logged = False  # per worker


def new_id() -> str:
	"""Server-issued, unguessable id (CSPRNG) — never keyed by user or challenge."""
	return frappe.generate_hash()


def store_ceremony(record: dict, ttl: int = CEREMONY_TTL) -> str:
	state_id = new_id()
	_put_json(CEREMONY_PREFIX + state_id, record, ttl)
	return state_id


def consume_ceremony(state_id: str) -> dict | None:
	"""Atomically fetch-and-invalidate; exactly one caller wins across workers.

	Returns ``None`` when the record was consumed, expired, evicted, or never
	existed — callers MUST fail closed (typed ``CeremonyExpired``)."""
	return _consume_json(CEREMONY_PREFIX + state_id)


def store_uv_setup(record: dict, ttl: int = UV_SETUP_TTL) -> str:
	setup_id = new_id()
	_put_json(UV_SETUP_PREFIX + setup_id, record, ttl)
	return setup_id


def consume_uv_setup(setup_id: str) -> dict | None:
	return _consume_json(UV_SETUP_PREFIX + setup_id)


def get_uv_setup(setup_id: str) -> dict | None:
	"""Read a UV setup without consuming it.

	Wrong password attempts remain retryable (subject to the password throttle);
	the record is atomically consumed only after a correct password.
	"""
	return _get_json(UV_SETUP_PREFIX + setup_id)


def store_otp_fallback(tmp_id: str, record: dict, ttl: int = OTP_FALLBACK_TTL) -> None:
	"""Authorize exactly one core-OTP completion initiated by this app.

	Core's public login endpoint can otherwise complete OTP directly and bypass the
	passkey second-factor route. The marker is keyed by core's own ``tmp_id`` and is
	consumed by the final ``on_login`` hook only after core has accepted the OTP.
	"""
	_put_json(OTP_FALLBACK_PREFIX + tmp_id, record, ttl)


def consume_otp_fallback(tmp_id: str) -> dict | None:
	return _consume_json(OTP_FALLBACK_PREFIX + tmp_id)


def get_otp_fallback(tmp_id: str) -> dict | None:
	return _get_json(OTP_FALLBACK_PREFIX + tmp_id)


def store_grant(token_hash: str, record: dict, ttl: int = GRANT_TTL) -> None:
	"""Keyed by sha256(token) — only the hash is ever stored."""
	_put_json(GRANT_PREFIX + token_hash, record, ttl)


def consume_grant(token_hash: str) -> dict | None:
	return _consume_json(GRANT_PREFIX + token_hash)


def store_setup_link(record: dict) -> str:
	"""Keep a one-time setup link and return its token; only the token's hash is stored."""
	token = new_id()
	_put_json(SETUP_LINK_PREFIX + setup_link_hash(token), record, SETUP_LINK_TTL)
	return token


def get_setup_link(token: str) -> dict | None:
	return _get_json(SETUP_LINK_PREFIX + setup_link_hash(token))


def consume_setup_link(token: str) -> dict | None:
	return _consume_json(SETUP_LINK_PREFIX + setup_link_hash(token))


def setup_link_hash(token: str) -> str:
	return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def sid_hash(sid: str | None) -> str | None:
	"""The only form a session id takes in this store, in keys and in records: anyone who
	can read the app's Redis keys (a SCAN, a backup, a monitoring tool) sees no live sid."""
	return hashlib.sha256(sid.encode("utf-8")).hexdigest() if sid else None


def sudo_window_name(sid: str) -> str:
	return SUDO_PREFIX + sid_hash(sid)


def set_sudo_window(sid: str, record: dict, ttl: int) -> None:
	_put_json(sudo_window_name(sid), record, ttl)


def get_sudo_window(sid: str) -> dict | None:
	return _get_json(sudo_window_name(sid))


def clear_sudo_window(sid: str) -> None:
	frappe.cache.delete(_make_key(sudo_window_name(sid)))


def mark_sessions_ended(session_keys: list[str], ttl: int) -> None:
	"""Record each session (by ``sid_hash`` of the id core stores it under) as ended for ``ttl``
	seconds. All marks live in one hash, field -> expiry epoch, read on every signed-in request;
	expired fields are dropped here."""
	if not session_keys:
		return
	name, now = _make_key(ENDED_SESSIONS), int(time.time())
	# redis.Redis's own hash reads: the wrapper's pickle and re-make the key.
	marks = redis.Redis.hgetall(frappe.cache, name)
	expired = [field for field, until in marks.items() if int(until) <= now]
	pipe = frappe.cache.pipeline()
	if expired:
		pipe.hdel(name, *expired)
	pipe.hset(name, mapping=dict.fromkeys(session_keys, now + ttl))
	pipe.execute()


def is_session_ended(session_key: str) -> bool:
	"""Whether the session is marked ended. An unreachable cache counts as not ended (logged once
	per worker), so a cache outage doesn't fail every signed-in request."""
	global _is_cache_error_logged
	try:
		until = redis.Redis.hget(frappe.cache, _make_key(ENDED_SESSIONS), session_key)
	except redis.exceptions.ConnectionError:
		if not _is_cache_error_logged:
			_is_cache_error_logged = True
			frappe.logger("passkeys").warning("ended-session check skipped: cache unreachable", exc_info=True)
		return False
	return until is not None and int(until) > time.time()


def bump_counter(name: str, ttl: int) -> int:
	"""Pinned idiom: ``SET key 0 EX ttl NX`` + ``INCR`` in one pipeline — a
	worker dying between a naive INCR and EXPIRE would leave an immortal
	counter. A Redis flush or eviction resetting a counter is accepted (throttles fail open); a
	site-cache clear keeps it (``persistent_cache_keys``)."""
	key = _make_key(name)
	pipe = frappe.cache.pipeline()
	pipe.set(key, 0, ex=ttl, nx=True)
	pipe.incr(key)
	return pipe.execute()[1]


def get_counter(name: str) -> int:
	raw = frappe.cache.get(_make_key(name))  # nosemgrep: frappe-cache-breaks-multitenancy
	return int(raw) if raw is not None else 0


def clear_counter(name: str) -> None:
	frappe.cache.delete(_make_key(name))


def claim_password_attempt(user: str) -> int:
	return bump_counter(PASSWORD_FAILURE_PREFIX + user, PASSWORD_FAILURE_TTL)


def clear_password_failures(user: str) -> None:
	clear_counter(PASSWORD_FAILURE_PREFIX + user)


def rate_limit_user(name: str, limit: int, ttl: int) -> None:
	"""Per-user rate limit for signed-in endpoints: core ``@rate_limit`` keys on the IP
	or a client-controlled form field, never the session user. The ``limit``-th call in
	the window passes; the next raises 429. A flush or eviction resets it (fails open)."""
	user = frappe.session.user or "Guest"
	if bump_counter(f"{RATE_LIMIT_PREFIX}{name}:{user}", ttl) > limit:
		raise frappe.TooManyRequestsError(frappe._("You've hit the rate limit. Please try again shortly."))


def read_binder_cookie() -> str | None:
	"""The binder value carried on the current request, or ``None``."""
	request = getattr(frappe.local, "request", None)
	if request is None:
		return None
	cookies = getattr(request, "cookies", None)
	if cookies is None:
		return None
	return cookies.get(BINDER_COOKIE) or None


def set_binder_cookie() -> str | None:
	"""Set-iff-absent + sliding refresh: reuse the request's existing
	binder value if present, else mint one; (re)send it with a fresh Max-Age.
	Returns the value whose sha256 the ceremony record should store, or ``None``
	when there is no cookie manager (no HTTP context) — the caller then stores a
	``None`` binder hash and every ``verify_*`` fails closed."""
	manager = getattr(frappe.local, "cookie_manager", None)
	if manager is None:
		return None
	value = read_binder_cookie() or frappe.generate_hash()
	manager.set_cookie(
		BINDER_COOKIE,
		value,
		httponly=True,
		samesite="Lax",
		secure=True,
		max_age=BINDER_MAX_AGE,
	)
	return value


def binder_hash(value: str | None) -> str | None:
	return hashlib.sha256(value.encode("utf-8")).hexdigest() if value else None


def binder_matches(stored_hash: str | None) -> bool:
	"""Fail-closed match: the request must carry a binder cookie whose
	sha256 equals the value stored at begin time. A missing stored hash (record
	minted without a cookie manager) or a missing/mismatched request cookie both
	return ``False`` — an attacker cannot set or read this HttpOnly cookie
	cross-site, which is the structural login-CSRF defence."""
	if not stored_hash:
		return False
	got = read_binder_cookie()
	return bool(got) and binder_hash(got) == stored_hash


def _make_key(name: str) -> bytes:
	# site-scoped structurally: b"<db_name>|<name>"
	return frappe.cache.make_key(name)


def _put_json(name: str, record: dict, ttl: int) -> None:
	# TTL at write; JSON; never touches frappe.local.cache
	# nosemgrep: frappe-cache-breaks-multitenancy
	frappe.cache.set(_make_key(name), json.dumps(record), ex=ttl)


def _get_json(name: str) -> dict | None:
	raw = frappe.cache.get(_make_key(name))  # nosemgrep: frappe-cache-breaks-multitenancy
	return json.loads(raw) if raw is not None else None


def _consume_json(name: str) -> dict | None:
	key = _make_key(name)
	try:
		raw = frappe.cache.getdel(key)  # Redis >= 6.2
	except redis.exceptions.ResponseError:
		raw = _consume_via_pipeline(key)
	return json.loads(raw) if raw is not None else None


def _consume_via_pipeline(key: bytes) -> bytes | None:
	"""MULTI/EXEC fallback for Redis < 6.2: proceed iff the value was present
	AND this caller's DELETE removed it (delete count == 1)."""
	pipe = frappe.cache.pipeline()
	pipe.get(key)
	pipe.delete(key)
	raw, deleted = pipe.execute()
	if raw is None or not deleted:
		return None
	return raw
