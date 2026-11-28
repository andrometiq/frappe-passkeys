# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Desk ``extend_bootinfo`` plus per-user nudge and enforcement state. Folds into
``frappe/passkey.py`` on the core merge. ``extend_bootinfo`` fires on every Desk boot,
so this module must not import ``webauthn``, directly or transitively.

Per-user state is stored the twofactor way: site-wide ``DefaultValue`` rows keyed
``{user}_passkey_nudge`` / ``{user}_passkey_enforce`` / ``{user}_passkey_exempt`` under the
``__passkeys`` parent, so a decline is recordable before any credential exists and an
exemption survives Role Profile syncs."""

import hashlib
import json
import re

import frappe
from frappe.model.document import Document
from frappe.permissions import ALL_USER_ROLE, AUTOMATIC_ROLES, GUEST_ROLE, SYSTEM_USER_ROLE
from frappe.query_builder import Criterion
from frappe.query_builder.functions import Concat, Count
from frappe.utils import cint, get_datetime, getdate, now_datetime, nowdate

from passkeys import ceremony, notifications, policy, rp_admin, session
from passkeys.install import DEFAULTS_PARENT, dormant

ENFORCEMENT_PREVIEW_KEY = "passkeys:enforcement-preview"
ENFORCEMENT_PREVIEW_TTL = 8 * 24 * 60 * 60
# The unsaved form inputs a draft count reads: everything enforcement_preview_signature covers.
ENFORCEMENT_DRAFT_TEXT_FIELDS = ("passkey_rp_id", "passkey_origins", "passkey_app_origins")
ENFORCEMENT_DRAFT_CHECK_FIELDS = (
	"login_with_passkey",
	"passkey_as_second_factor",
	"passkey_enforce_privileged_always",
)
ENFORCEMENT_DRAFT_FIELDS = {
	*ENFORCEMENT_DRAFT_TEXT_FIELDS,
	*ENFORCEMENT_DRAFT_CHECK_FIELDS,
	"passkey_enforce_scope",
	"passkey_enforce_roles",
}
# Far above any real site's settings; they bound what one draft count costs.
ENFORCEMENT_DRAFT_TEXT_MAX_LENGTH = 10_000
ENFORCEMENT_DRAFT_MAX_ROLES = 1_000
# Scans are numbered within an epoch that is born with the hash, so a scan begun before an
# eviction or flush can never publish into the hash that replaced it.
_ENFORCEMENT_PREVIEW_START = """
redis.call("HSETNX", KEYS[1], "epoch", ARGV[1])
local scan = redis.call("HINCRBY", KEYS[1], "seq", 1)
redis.call("EXPIRE", KEYS[1], ARGV[2])
return {redis.call("HGET", KEYS[1], "epoch"), scan}
"""
_ENFORCEMENT_PREVIEW_PUBLISH = """
if redis.call("HGET", KEYS[1], "epoch") ~= ARGV[5] then
    return 0
end
local previous = redis.call("HGET", KEYS[1], "scan:" .. ARGV[1])
if previous and tonumber(previous) > tonumber(ARGV[2]) then
    return 0
end
redis.call("HSET", KEYS[1], "scan:" .. ARGV[1], ARGV[2], "result:" .. ARGV[1], ARGV[3])
redis.call("EXPIRE", KEYS[1], ARGV[4])
return 1
"""
_ENFORCEMENT_PREVIEW_PRUNE = """
local keep = {epoch = true, seq = true, ["scan:" .. ARGV[1]] = true, ["result:" .. ARGV[1]] = true}
for _, field in ipairs(redis.call("HKEYS", KEYS[1])) do
    if not keep[field] then
        redis.call("HDEL", KEYS[1], field)
    end
end
"""

NUDGE_EVENTS = ("shown", "declined", "opt_out")

_EMPTY_NUDGE = {"declines": 0, "last_shown": None, "opt_out": 0}

# ``defer`` spends one grace login; ``incapable`` folds no counter (admin advisory only).
ENFORCE_EVENTS = ("defer", "incapable")

_EMPTY_ENFORCE = {"grace_used": 0}

# Privileged roles stay in enrollment scope by default.
PRIVILEGED_ROLES = {"System Manager"}


def hide_from_apps_screen() -> bool:
	"""``add_to_apps_screen`` permission hook: the entry exists for its logo, never as a tile."""
	return False


def get_default_value(key: str, *, for_update: bool = False) -> str | None:
	"""Read one ``__passkeys`` row by its exact key, from the database. Never
	``frappe.db.get_default``: it is cache-served, and on a miss it falls back to
	``scrub(key)``, so ``mary-jane@x`` would read ``mary_jane@x``'s row."""
	return frappe.db.get_value(
		"DefaultValue", {"parent": DEFAULTS_PARENT, "defkey": key}, "defvalue", for_update=for_update
	)


def _nudge_key(user: str) -> str:
	return f"{user}_passkey_nudge"


def _load_state(key: str, empty: dict, *, for_update: bool = False) -> dict:
	raw = get_default_value(key, for_update=for_update)
	data = json.loads(raw) if raw else None
	return {**empty, **data} if isinstance(data, dict) else dict(empty)


def _lock_state(user: str, key: str, empty: dict) -> dict:
	"""Read a state row for a read-modify-write: the User lock serializes writers and the
	locking read bypasses a stale transaction snapshot."""
	frappe.db.get_value("User", user, "name", for_update=True)
	return _load_state(key, empty, for_update=True)


def get_nudge_state(user: str) -> dict:
	"""The user's ``{declines, last_shown, opt_out}`` nudge state."""
	return _load_state(_nudge_key(user), _EMPTY_NUDGE)


def record_nudge_event(user: str, event: str) -> dict:
	"""Fold a nudge event into the user's state and return it. ``shown`` counts a prompt
	(a network-retried ``shown`` may double-count — never gains a prompt); ``declined``
	("Not now") only refreshes the cooldown anchor; ``opt_out`` is terminal."""
	if event not in NUDGE_EVENTS:
		frappe.throw(frappe._("Unknown nudge event."), frappe.ValidationError)
	state = _lock_state(user, _nudge_key(user), _EMPTY_NUDGE)
	if event == "shown":
		state["declines"] = cint(state["declines"]) + 1
	if event in ("shown", "declined"):
		state["last_shown"] = now_datetime().isoformat()
	if event == "opt_out":
		state["opt_out"] = 1
	frappe.db.set_default(_nudge_key(user), json.dumps(state), parent=DEFAULTS_PARENT)
	return state


def is_enforcing(settings) -> bool:
	"""True when the site requires a passkey from someone: scope is not ``No one``,
	or System Managers are always included. Independent of the start date."""
	scope = settings.passkey_enforce_scope or "No one"
	return scope != "No one" or bool(cint(settings.passkey_enforce_privileged_always))


def _date_reached(settings) -> bool:
	"""Blank or a date on or before today (server clock). A future date is the runway."""
	after = settings.passkey_enforce_after
	return not after or getdate(after) <= getdate(nowdate())


def _everyone_else_rung(settings) -> str:
	return "off" if settings.passkey_everyone_else == "Off" else "nudge"


def effective_rung(user: str, settings) -> str:
	"""``off`` | ``nudge`` | ``enforce`` for this user.

	No login mode is ``off``. The exempt marker and anyone outside the scope take
	Everyone else. In-scope users are ``enforce`` once Starting on has been reached
	(blank counts as reached) and ``nudge`` before that date."""
	if not (cint(settings.login_with_passkey) or cint(settings.passkey_as_second_factor)):
		return "off"
	if policy.get_site_rp_id(settings) is None:
		return "off"
	if _user_in_enforce_scope(user, settings):
		return "enforce" if _date_reached(settings) else "nudge"
	return _everyone_else_rung(settings)


def _enforce_key(user: str) -> str:
	return f"{user}_passkey_enforce"


def get_enforcement_state(user: str) -> dict:
	"""The user's ``{grace_used}`` state: prompts deferred since coming in scope."""
	return _load_state(_enforce_key(user), _EMPTY_ENFORCE)


def record_enforcement_defer(user: str) -> dict:
	"""Spend one grace login ("Remind me later"); the endpoint first claims a per-session
	idempotency key. Returns the new state."""
	state = _lock_state(user, _enforce_key(user), _EMPTY_ENFORCE)
	state["grace_used"] = cint(state["grace_used"]) + 1
	frappe.db.set_default(_enforce_key(user), json.dumps(state), parent=DEFAULTS_PARENT)
	return state


def _exempt_key(user: str) -> str:
	return f"{user}_passkey_exempt"


def is_exempt(user: str) -> bool:
	"""The per-user enforcement exemption a System Manager grants on the User form."""
	return get_default_value(_exempt_key(user)) == "1"


def set_exempt(user: str, exempt: bool) -> None:
	if exempt:
		frappe.db.set_default(_exempt_key(user), "1", parent=DEFAULTS_PARENT)
	else:
		frappe.defaults.clear_default(_exempt_key(user), parent=DEFAULTS_PARENT)


def clear_enforcement_state(user: str) -> None:
	"""Refill the user's grace budget (the admin grace reset). The incapable-advisory dedup
	marker is not a grace counter and stays."""
	frappe.defaults.clear_default(_enforce_key(user), parent=DEFAULTS_PARENT)


def get_user_state_keys(user: str) -> tuple[str, ...]:
	"""Every per-user ``__passkeys`` key; the User delete and rename cascades walk this."""
	return (
		_nudge_key(user),
		_enforce_key(user),
		_exempt_key(user),
		notifications.incapable_notify_key(user),
	)


def clear_user_state(user: str) -> None:
	frappe.db.delete(
		"DefaultValue", {"parent": DEFAULTS_PARENT, "defkey": ("in", list(get_user_state_keys(user)))}
	)


def rename_user_state(old: str, new: str, merge: bool) -> None:
	"""Move ``old``'s rows to ``new`` in place; a merge keeps each row the target
	already has. In place, not copy-then-delete: the site collation is case- and
	accent-insensitive, so after a case-only rename both keys match the same row."""
	for old_key, new_key in zip(get_user_state_keys(old), get_user_state_keys(new), strict=True):
		old_row = {"parent": DEFAULTS_PARENT, "defkey": old_key}
		if merge and get_default_value(new_key) is not None:
			frappe.db.delete("DefaultValue", old_row)
		else:
			frappe.db.set_value("DefaultValue", old_row, "defkey", new_key, update_modified=False)


def _cadence_ok(user: str, settings, state: dict) -> bool:
	"""Shared nudge/upsell cadence: a login mode is on, this user's rung is ``nudge``
	(under ``enforce`` the interstitial owns the surface), and the thresholds hold. The
	caller applies any credential-count gate."""
	if not (cint(settings.login_with_passkey) or cint(settings.passkey_as_second_factor)):
		return False
	if effective_rung(user, settings) != "nudge":
		return False
	return _nudge_thresholds_ok(settings, state)


def _nudge_thresholds_ok(settings, state: dict) -> bool:
	"""Opt-out, prompt cap and cooldown shared by ordinary and degraded nudges."""
	if cint(state["opt_out"]) or cint(state["declines"]) >= cint(settings.passkey_nudge_max_prompts):
		return False
	last_shown = state["last_shown"]
	cooldown_seconds = cint(settings.passkey_nudge_cooldown_days) * 86400
	return not last_shown or (now_datetime() - get_datetime(last_shown)).total_seconds() >= cooldown_seconds


def nudge_eligible(user: str, settings, credential_count: int, state: dict | None = None) -> bool:
	"""Enrollment-nudge cadence for a user with no passkey. The client ANDs its own
	capability detection; cadence is never a client claim."""
	if cint(credential_count) > 0:
		return False
	state = state if state is not None else get_nudge_state(user)
	return _cadence_ok(user, settings, state)


def upsell_eligible(user: str, settings, state: dict | None = None) -> bool:
	"""Post-hybrid (QR) upsell cadence: the nudge cadence without the zero-credential
	gate, since the user just signed in with a passkey."""
	state = state if state is not None else get_nudge_state(user)
	return _cadence_ok(user, settings, state)


def assigned_roles(user: str) -> set[str]:
	"""Roles on the user's Has Role rows.

	``frappe.get_roles("Administrator")`` returns every Role, so a selected role would
	match Administrator as soon as the Role exists."""
	return set(
		frappe.get_all(
			"Has Role",
			filters={"parent": user, "parenttype": "User"},
			pluck="role",
		)
	)


def _user_in_enforce_scope(user: str, settings) -> bool:
	"""The per-user exemption wins; then privileged roles when that safeguard is on;
	then Selected roles; All users matches everyone else; No one matches nobody.
	Administrator is privileged. The start date is not part of this test."""
	if is_exempt(user):
		return False
	# Administrator holds every Role implicitly, so only its assigned rows count; everyone
	# else is matched on effective roles, which include implicit ones such as Desk User.
	roles = assigned_roles(user) if user == "Administrator" else set(frappe.get_roles(user))
	privileged = user == "Administrator" or bool(roles & PRIVILEGED_ROLES)
	if cint(settings.passkey_enforce_privileged_always) and privileged:
		return True
	scope = settings.passkey_enforce_scope or "No one"
	if scope == "Selected roles":
		target = {row.role for row in (settings.passkey_enforce_roles or [])}
		return bool(roles & target)
	return scope == "All users"


def users_to_enroll_query(settings, site_rp_id: str):
	"""One query for the names of the enabled users ``settings`` requires a passkey from who
	have no enabled passkey for ``site_rp_id``; ``None`` when it requires nobody. The set form
	of ``_user_in_enforce_scope``, ``frappe.get_roles`` included: change them together
	(``test_enforcement`` checks they agree). Index-driven left joins, not ``EXISTS``: MariaDB
	materializes those, which is ten times slower at 20,000 users."""
	user = frappe.qb.DocType("User")
	has_role = frappe.qb.DocType("Has Role")  # one joined row per matching role, or none
	is_administrator = user.name == "Administrator"
	scope = settings.passkey_enforce_scope or "No one"
	is_privileged_included = bool(cint(settings.passkey_enforce_privileged_always))
	target = (
		{row.role for row in (settings.passkey_enforce_roles or [])} if scope == "Selected roles" else set()
	)
	in_scope = []
	if is_privileged_included:
		in_scope.append(is_administrator | has_role.role.isin(sorted(PRIVILEGED_ROLES)))
	# Administrator: its assigned rows only. Everyone else: assigned roles minus the automatic
	# ones, plus All and Guest, plus Desk User for a System User.
	if target:
		in_scope.append(is_administrator & has_role.role.isin(sorted(target)))
	if target & {ALL_USER_ROLE, GUEST_ROLE}:
		in_scope.append(~is_administrator)
	if assigned := target - set(AUTOMATIC_ROLES):
		in_scope.append(~is_administrator & has_role.role.isin(sorted(assigned)))
	if SYSTEM_USER_ROLE in target:
		in_scope.append(~is_administrator & (user.user_type == "System User"))
	if scope != "All users" and not in_scope:
		return None

	credential = frappe.qb.DocType("WebAuthn Credential")
	default = frappe.qb.DocType("DefaultValue")
	query = (
		frappe.qb.from_(user)
		.left_join(credential)
		.on((credential.user == user.name) & (credential.enabled == 1) & (credential.rp_id == site_rp_id))
		.left_join(default)  # the exemption marker
		.on(
			(default.parent == DEFAULTS_PARENT)
			& (default.defkey == Concat(user.name, _exempt_key("")))
			& (default.defvalue == "1")
		)
		.select(user.name)
		.distinct()
		.where((user.enabled == 1) & (user.name != "Guest"))
		.where(credential.name.isnull() & default.name.isnull())
	)
	if scope == "All users":
		return query
	if roles := target | (PRIVILEGED_ROLES if is_privileged_included else set()):
		query = query.left_join(has_role).on(
			(has_role.parenttype == "User")
			& (has_role.parent == user.name)
			& has_role.role.isin(sorted(roles))
		)
	return query.where(Criterion.any(in_scope))


def count_users_to_enroll(settings, site_rp_id: str) -> int:
	query = users_to_enroll_query(settings, site_rp_id)
	return cint(frappe.qb.from_(query).select(Count("*")).run()[0][0]) if query else 0


def build_enforcement(user: str, settings, credential_count: int, nudge_state: dict | None = None) -> dict:
	"""The server-owned enforcement verdict; the client only ANDs its device-capability
	probe. ``in_scope`` is the enforce rung (scope match, start date reached, a login mode on);
	``blocking`` bites an in-scope user with no passkey and no grace left.
	``incapable_policy`` governs a device that cannot create a passkey — phone/QR
	enrollment is always offered. ``degrade_nudge_eligible`` applies the nudge
	thresholds to such a user under Degrade."""
	effective = effective_rung(user, settings)
	incapable_policy = (
		"block_notify" if settings.passkey_enforce_incapable == "Block + Notify Admin" else "degrade"
	)
	grace_total = cint(settings.passkey_enforce_grace_logins)

	in_scope = effective == "enforce"
	# only in-scope users pay the grace read
	grace_used = cint(get_enforcement_state(user)["grace_used"]) if in_scope else 0
	grace_remaining = max(0, grace_total - grace_used) if in_scope else grace_total
	blocking = in_scope and credential_count == 0 and grace_remaining == 0

	if not in_scope:
		reason = effective
	elif credential_count > 0:
		reason = "satisfied"
	elif blocking:
		reason = "blocking"
	else:
		reason = "grace"

	return {
		"enforcing": is_enforcing(settings),
		"effective": effective,
		"in_scope": in_scope,
		"blocking": blocking,
		"grace_remaining": grace_remaining,
		"grace_total": grace_total,
		"incapable_policy": incapable_policy,
		"degrade_nudge_eligible": (
			in_scope
			and credential_count == 0
			and incapable_policy == "degrade"
			and _nudge_thresholds_ok(
				settings, nudge_state if nudge_state is not None else get_nudge_state(user)
			)
		),
		"reason": reason,
	}


def build_passkeys_boot(user: str) -> dict:
	"""The ``frappe.boot.passkeys`` contract shared by the Desk boot and the portal
	``/passkeys`` page: server state only, never an echoed client value. ``enabled`` (any
	mode on) gates the management UI; ``post_login_method`` is this session's sudo-window
	class; ``impersonated`` makes the UI read-only and silences the enrollment prompts (the
	endpoints refuse such a session regardless)."""
	settings = frappe.get_cached_doc("Passkey Settings")
	first = bool(cint(settings.login_with_passkey))
	second = bool(cint(settings.passkey_as_second_factor))
	credential_count = ceremony.count_usable_credentials(user)
	state = get_nudge_state(user)
	return {
		"enabled": first or second,
		"modes": {"first_factor": first, "second_factor": second},
		"credential_count": credential_count,
		"passkey_only_login": cint(
			frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login")
		),
		"nudge_state": {
			**state,
			"eligible": nudge_eligible(user, settings, credential_count, state),
		},
		"post_login_method": _post_login_method(user),
		"impersonated": session.is_impersonated(),
		"conditional_create": bool(cint(settings.passkey_conditional_create)),
		"upsell_eligible": upsell_eligible(user, settings, state),
		"enforcement": build_enforcement(user, settings, credential_count, state),
		"rp_id": policy.resolve_rp_id(settings),
		"site_rp_id": policy.get_site_rp_id(settings),
		**(
			{"rp_alert": policy.get_rp_scope_problem(settings)}
			if "System Manager" in frappe.get_roles(user)
			else {}
		),
	}


def enforcement_preview_signature(settings) -> str:
	inputs = (
		policy.get_site_rp_id(settings),
		cint(settings.login_with_passkey),
		cint(settings.passkey_as_second_factor),
		settings.passkey_enforce_scope or "No one",
		cint(settings.passkey_enforce_privileged_always),
		sorted(row.role for row in (settings.passkey_enforce_roles or [])),
	)
	return hashlib.sha256(json.dumps(inputs).encode()).hexdigest()[:16]


def get_enforcement_preview(signature: str) -> dict | None:
	"""The cached count for one policy signature, saved or draft; never computes."""
	if not (isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{16}", signature)):
		frappe.throw(frappe._("Unknown enforcement preview."), frappe.ValidationError)
	scan, result = frappe.cache.hmget(
		frappe.cache.make_key(ENFORCEMENT_PREVIEW_KEY), [f"scan:{signature}", f"result:{signature}"]
	)
	return {**json.loads(result), "scan": int(scan)} if result is not None else None


def get_draft_settings(draft) -> Document:
	"""The saved Passkey Settings with a form's unsaved enforcement inputs laid over, in memory
	only: what a draft count reads. Refuses any other shape or an oversized input."""
	settings = frappe.get_doc("Passkey Settings")
	is_valid = (
		isinstance(draft, dict)
		and set(draft) == ENFORCEMENT_DRAFT_FIELDS
		and all(
			isinstance(draft[field], str) and len(draft[field]) <= ENFORCEMENT_DRAFT_TEXT_MAX_LENGTH
			for field in ENFORCEMENT_DRAFT_TEXT_FIELDS
		)
		and all(draft[field] in (0, 1) for field in ENFORCEMENT_DRAFT_CHECK_FIELDS)
		and draft["passkey_enforce_scope"] in settings.meta.get_options("passkey_enforce_scope").split("\n")
		and isinstance(draft["passkey_enforce_roles"], list)
		and len(draft["passkey_enforce_roles"]) <= ENFORCEMENT_DRAFT_MAX_ROLES
		and all(
			isinstance(role, str) and 0 < len(role) <= frappe.db.VARCHAR_LEN
			for role in draft["passkey_enforce_roles"]
		)
	)
	if not is_valid:
		frappe.throw(frappe._("The unsaved enforcement settings could not be read."), frappe.ValidationError)
	settings.update({field: value for field, value in draft.items() if field != "passkey_enforce_roles"})
	settings.set("passkey_enforce_roles", [{"role": role} for role in draft["passkey_enforce_roles"]])
	return settings


def count_enforcement_draft(draft_json: object) -> dict | None:
	"""Queue a count of an unsaved enforcement choice (the form's JSON). Returns its signature
	and the scan number its count will exceed, or ``None`` when the job queue is full."""
	try:
		draft = json.loads(draft_json)
	except (TypeError, ValueError):
		draft = None
	signature = enforcement_preview_signature(get_draft_settings(draft))
	after_scan = get_enforcement_preview_scan()
	if not enqueue_enforcement_preview(draft):
		return None
	return {"signature": signature, "after_scan": after_scan}


def settings_banner_context() -> dict:
	"""Settings-form context; the enforcement preview is read only from cache."""
	settings = frappe.get_doc("Passkey Settings")
	return {
		"core_two_factor_auth": bool(cint(frappe.get_system_settings("enable_two_factor_auth"))),
		"disable_user_pass_login": bool(cint(frappe.get_system_settings("disable_user_pass_login"))),
		"passkey_only_user_count": frappe.db.count("WebAuthn User Handle", {"passkey_only_login": 1}),
		"enforcement_preview": get_enforcement_preview(enforcement_preview_signature(settings)),
		"stale_passkeys": rp_admin.stale_passkey_summary(settings),
	}


def enqueue_enforcement_preview(draft: dict | None = None) -> bool:
	"""Queue a count of the saved policy, or of ``draft`` on the short queue: the form waits on it."""
	# No job_id dedupe: rq's lookup of a just-finished job can raise, which would fail the
	# settings save; the job is idempotent and the endpoints that queue it are rate-limited.
	try:
		frappe.enqueue(
			"passkeys.boot.refresh_enforcement_preview",
			queue="short" if draft else "long",
			enqueue_after_commit=True,
			draft=draft,
		)
	except frappe.QueueOverloaded as exc:
		message_id = getattr(exc, "__frappe_exc_id", None)
		if message_id:
			frappe.local.message_log[:] = [
				message
				for message in frappe.local.message_log
				if message.get("__frappe_exc_id") != message_id
			]
		return False
	return True


def get_enforcement_preview_scan() -> int:
	return int(frappe.cache.hmget(frappe.cache.make_key(ENFORCEMENT_PREVIEW_KEY), ["seq"])[0] or 0)


def refresh_enforcement_preview(draft: dict | None = None) -> None:
	"""Cache the enrollment count of the saved policy, or of an unsaved ``draft`` of it, under
	its signature."""
	if dormant():
		return
	name = frappe.cache.make_key(ENFORCEMENT_PREVIEW_KEY)
	epoch, scan = frappe.cache.register_script(_ENFORCEMENT_PREVIEW_START)(
		keys=[name], args=[frappe.generate_hash(length=16), ENFORCEMENT_PREVIEW_TTL]
	)
	computed_at = frappe.utils.now()
	settings = get_draft_settings(draft) if draft else frappe.get_doc("Passkey Settings")
	count = 0
	site_rp_id = policy.get_site_rp_id(settings)
	if (
		site_rp_id
		and (cint(settings.login_with_passkey) or cint(settings.passkey_as_second_factor))
		and is_enforcing(settings)
	):
		count = count_users_to_enroll(settings, site_rp_id)
	signature = enforcement_preview_signature(settings)
	frappe.cache.register_script(_ENFORCEMENT_PREVIEW_PUBLISH)(
		keys=[name],
		args=[
			signature,
			scan,
			json.dumps({"count": count, "computed_at": computed_at}),
			ENFORCEMENT_PREVIEW_TTL,
			epoch,
		],
	)


def prune_enforcement_previews() -> None:
	"""Daily: drop every cached count but the saved policy's (drafts, earlier policies). The scan
	numbering stays, so a form waiting on a newer scan still gets it."""
	if dormant():
		return
	signature = enforcement_preview_signature(frappe.get_doc("Passkey Settings"))
	frappe.cache.register_script(_ENFORCEMENT_PREVIEW_PRUNE)(
		keys=[frappe.cache.make_key(ENFORCEMENT_PREVIEW_KEY)], args=[signature]
	)


def _post_login_method(user: str) -> str | None:
	window = session.get_window(user)
	return window.get("seeded_by") if window else None


def extend_bootinfo(bootinfo):
	"""``extend_bootinfo`` hook: publish ``bootinfo.passkeys``. Never raises. A dormant
	shell publishes nothing, so the client bundles remove themselves."""
	try:
		if dormant():
			return
		user = frappe.session.user
		if not user or user in ("Guest", ""):
			return
		bootinfo.passkeys = build_passkeys_boot(user)
	except Exception:
		frappe.log_error(title="passkeys: extend_bootinfo failed", defer_insert=True)
