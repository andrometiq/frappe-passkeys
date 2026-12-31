# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Sanctioned-hook enforcement seams (fold into core's own auth surface on the merge):
the final login veto, the forced password reset of the app's sign-in steps and its key guard on
core's password sign-in, the OAuth password-grant guard and the System Settings guard. On the
every-login and System Settings save paths, so this module must not import ``webauthn``."""

import functools
import inspect

import frappe
from frappe import _
from frappe.utils import cint

from passkeys import boot, ceremony, install, notifications, policy, session, state
from passkeys.passkeys.doctype.webauthn_user_handle.webauthn_user_handle import lock_passkey_modes


def on_login_veto(login_manager=None, **kwargs):
	"""``on_login`` veto, fired before ``make_session`` on every stock login path (v15 has
	no ``before_login``): enrolled second-factor users must finish the passkey (or the
	app-issued OTP fallback) leg, and passkey-only users, by their own switch or by role, need a
	passkey. The
	app's own passkey legs set ``flags.passkey_login`` and pass.

	Impersonation is recognised by dispatch identity, not by a non-Guest session: on the
	resumed-session paths (email link, OAuth) ``frappe.session.user`` is the cookie
	holder, possibly an attacker, while ``login_manager.user`` is the victim. Only
	same-user re-auth and a request dispatched to core's ``impersonate`` (which has its
	own permission gate) are exempt. Recovery for a stranded user: docs/recovery.md."""
	if install.dormant():
		return
	target = getattr(login_manager, "user", None) if login_manager is not None else None

	try:
		current = frappe.session.user
	except Exception:
		current = None
	if current and current not in ("Guest", ""):
		if target and target == current:
			return  # same-user re-auth is never a first-factor login to police
		if _request_is_core_method("frappe.core.doctype.user.user.impersonate"):
			return

	# Our own passkey legs flag themselves before login_as — those always pass.
	if session.is_passkey_sign_in(target):
		return

	if not target or target in ("Guest", ""):
		return  # Guest/empty are not logins

	restrictions = get_password_login_restrictions(target)
	if restrictions & {"second_factor", "passkey_only"} and _is_password_reset_completion():
		# Core rotates the password and then calls login_as(). Let the reset transaction
		# finish, but downgrade that login_as() to Guest: a reset key is never a passkey, and
		# the user signs in again with theirs.
		login_manager.user = "Guest"
		return
	if "second_factor" in restrictions and not _consume_allowed_otp_fallback(target):
		_refuse_password_login(target, {"second_factor"})

	# Preserve the existing passkey-only break-glass exemption. An Administrator
	# who explicitly enrolled a second-factor credential was handled above.
	if target == "Administrator":
		return

	_refuse_password_login(target, restrictions & {"passkey_only"})


def guard_reset_key_on_password_login(doc, method=None):
	"""User ``before_change``: a password sign-in starts no forced password reset for a user a passkey
	is required of, on the site's own login request or another endpoint's ``login()``; the app's
	two-step sign-in starts it after the passkey (``reset_expired_password``)."""
	if not doc.reset_password_key or not doc.has_value_changed("reset_password_key"):
		return
	if (
		not (_is_core_login_request() or _is_password_login_from_another_session(doc.name))
		or install.dormant()
	):
		return
	_refuse_password_login(doc.name, get_password_login_restrictions(doc.name))


def _refuse_password_login(user: str, restrictions: set[str]) -> None:
	if "second_factor" in restrictions:
		frappe.throw(
			_(
				"This account requires a passkey after the password. Please sign in from the passkey login form."
			),
			frappe.AuthenticationError,
		)
	if "passkey_only" in restrictions:
		notifications.record_refused_sign_in(user)
		frappe.throw(
			_("This account signs in with a passkey. Please use your passkey to continue."),
			frappe.AuthenticationError,
		)


def _is_core_login_request() -> bool:
	"""The request on which core's ``LoginManager`` runs its password ``login()``, by core's own
	condition: ``cmd == "login"`` or the ``/api/method/login`` path, whatever else ``cmd`` names."""
	form = getattr(frappe.local, "form_dict", None)
	request = getattr(frappe.local, "request", None)
	return (form is not None and form.get("cmd") == "login") or getattr(
		request, "path", None
	) == "/api/method/login"


def _is_password_login_from_another_session(user: str) -> bool:
	"""The request's ``LoginManager`` holds ``user`` though its session is not theirs, outside the
	app's passkey legs: another endpoint running core's ``login()``, from a guest, someone else's
	session or an API key (whose session stays Guest). The session is read from ``session_obj``,
	which ``frappe.set_user`` leaves alone. Forgot Password, sign-up and resets from the User form
	leave the login manager at the session's user."""
	current_session = getattr(frappe.local, "session_obj", None)
	login_manager = getattr(frappe.local, "login_manager", None)
	return (
		getattr(current_session, "user", None) != user
		and getattr(login_manager, "user", None) == user
		and not session.is_passkey_sign_in(user)
	)


def get_password_login_restrictions(user: str) -> set[str]:
	"""Shared account policy; core login enforces the site-wide password switch."""
	restrictions = set()
	if _must_use_passkey_second_factor(user):
		restrictions.add("second_factor")
	if _is_passkey_only(user) or is_passkey_only_by_role(user):
		restrictions.add("passkey_only")
	if cint(frappe.get_system_settings("disable_user_pass_login")):
		restrictions.add("site_disabled")
	return restrictions


def reset_expired_password(login_manager, user: str) -> bool:
	"""Core's forced password reset, for the app's sign-in steps where a session would be minted,
	after every factor. True when it applies: no session, and the link goes out as the site's own
	Frappe login sends it, by email from Frappe 16.36 and in ``redirect_to`` before."""
	login_manager.user = user
	if not login_manager.force_user_to_reset_password():
		return False
	emailed = _is_reset_link_emailed()
	link = frappe.get_doc("User", user)._reset_password(send_email=emailed, password_expired=True)
	frappe.local.response["message"] = "Password Reset"
	if not emailed:
		frappe.local.response["redirect_to"] = link
	return True


@functools.cache
def _is_reset_link_emailed() -> bool:
	"""Whether core's ``LoginManager.login`` emails the reset link (Frappe 16.36 on) instead of
	returning it. No name or signature marks the difference, so this reads the method's source,
	once per process: the releases that return the link are frozen code holding the
	``_reset_password(send_email=False`` call; any other login, a later refactor too, gets the email.
	Without source files, the compiled method's constants answer: only a login that returns the link
	names ``redirect_to``."""
	from frappe.auth import LoginManager

	try:
		source = "".join(inspect.getsource(LoginManager.login).split())
	except (OSError, TypeError):
		code = getattr(LoginManager.login, "__code__", None)
		return not code or "redirect_to" not in code.co_consts
	return "_reset_password(send_email=False" not in source


def guard_oauth_password_grant(doc, method=None):
	"""Core's token endpoint passes request.form to OAuthlib, before token insertion."""
	if install.dormant():
		return
	form = getattr(getattr(frappe.local, "request", None), "form", None)
	grant_type = (
		form.get("grant_type")
		if form is not None and "grant_type" in form
		else frappe.form_dict.get("grant_type")
	)
	if grant_type == "password" and get_password_login_restrictions(doc.user):
		frappe.throw(
			_("Password sign-in is not allowed for this account. Sign in using the site's login page."),
			frappe.AuthenticationError,
		)


def _is_passkey_only(user: str) -> bool:
	"""The per-user flag on the ``WebAuthn User Handle`` row. Administrator is exempt."""
	return (
		user != "Administrator"
		and bool(frappe.db.get_value("WebAuthn User Handle", {"user": user}, "passkey_only_login"))
		and ceremony.has_usable_credential(user)
	)


def is_passkey_only_by_role(user: str) -> bool:
	"""Whether Passkey Settings makes ``user`` passkey-only through a role, now that they have a
	usable passkey. Administrator, the emergency way in, is exempt. The assigned roles are read from
	the database next to the cached ones, so a role added a moment ago counts."""
	if user == "Administrator":
		return False
	settings = frappe.get_cached_doc("Passkey Settings")
	roles = {row.role for row in settings.get("passkey_only_roles") or []}
	if cint(settings.get("passkey_only_system_managers")):
		roles |= boot.PRIVILEGED_ROLES
	if not roles or not (cint(settings.login_with_passkey) or cint(settings.passkey_as_second_factor)):
		return False
	return bool(
		roles & (set(frappe.get_roles(user)) | boot.assigned_roles(user))
	) and ceremony.has_usable_credential(user)


def _must_use_passkey_second_factor(user: str) -> bool:
	"""Whether a stock password login must be vetoed for this enrolled user."""
	if not cint(frappe.db.get_single_value("Passkey Settings", "passkey_as_second_factor")):
		return False
	return bool(ceremony.has_usable_credential(user))


def _consume_allowed_otp_fallback(user: str) -> bool:
	"""Accept only the core OTP completion issued by ``fallback_to_otp``.

	The marker alone is not proof that OTP ran: alternate login endpoints preserve
	request parameters, so an email-link/OAuth request could otherwise carry a stolen
	``tmp_id`` into this hook. Core has already verified ``otp`` when this hook runs,
	but only on its own login route.
	"""
	form = getattr(frappe.local, "form_dict", None)
	if form is None or not form.get("otp"):
		return False
	if not session._is_core_password_login():
		return False
	tmp_id = form.get("tmp_id")
	if not tmp_id:
		return False
	tmp_id = str(tmp_id)
	record = state.get_otp_fallback(tmp_id)
	if not record or record.get("user") != user:
		return False
	# Core calls confirm_otp_token only while should_run_2fa() is true. Recheck
	# that policy here before consuming our marker so a concurrent role/settings
	# change cannot turn a request-shaped `otp` field into proof of verification.
	from frappe.twofactor import should_run_2fa

	if not should_run_2fa(user):
		return False
	consumed = state.consume_otp_fallback(tmp_id)
	return bool(consumed and consumed.get("user") == user)


def _is_password_reset_completion() -> bool:
	"""The request dispatched to core's ``update_password``, which validates the reset
	key before its ``login_as``. The caller downgrades that login to Guest, so a reset key
	never mints a session for a user a passkey is required of."""
	return _request_is_core_method("frappe.core.doctype.user.user.update_password")


def _request_is_core_method(method_dotted_path: str) -> bool:
	"""This request actually dispatched to core's ``method_dotted_path``. Frappe runs a
	truthy ``form_dict.cmd`` before any ``/api`` route, so the path alone is spoofable;
	``not cmd or cmd == method`` is the dispatcher's own branch condition, compared
	exactly."""
	request = getattr(frappe.local, "request", None)
	path = getattr(request, "path", None) if request is not None else None
	if not isinstance(path, str):
		return False
	if path.rstrip("/") not in (
		f"/api/method/{method_dotted_path}",
		f"/api/v1/method/{method_dotted_path}",
		f"/api/v2/method/{method_dotted_path}",
	):
		return False
	form = getattr(frappe.local, "form_dict", None)
	cmd = form.get("cmd") if form is not None else None
	return not cmd or cmd == method_dotted_path


def guard_system_settings(doc, method=None):
	"""System Settings ``validate``, the reverse half of the Passkey Settings floors:
	refuse turning core 2FA off while Passkey as Second Factor is on, and refuse
	disabling password login while that is the only passkey mode. Only a real 1→0 / 0→1
	flip is refused, so a console-created desync never deadlocks System Settings (the
	posture panel flags it). Values are read under row locks (docs/security.md)."""
	if install.dormant():
		return
	if not cint(doc.disable_user_pass_login) and cint(doc.enable_two_factor_auth):
		return  # neither floor can weaken
	modes = lock_passkey_modes()
	_guard_password_login_floor(doc, modes)
	_guard_two_factor_floor(doc, modes)


def _guard_password_login_floor(doc, modes) -> None:
	if not cint(doc.disable_user_pass_login):
		return
	if policy.lock_system_setting("disable_user_pass_login"):
		return  # already on — not a 0→1 flip
	if not modes.passkey_as_second_factor or modes.login_with_passkey:
		return
	frappe.throw(
		_(
			"Cannot disable username/password login while Passkey as Second Factor is the only passkey mode: enrolled users would have no way to sign in. Enable Login with Passkey or turn off Passkey as Second Factor in Passkey Settings first."
		),
		frappe.ValidationError,
	)


def _guard_two_factor_floor(doc, modes) -> None:
	if cint(doc.enable_two_factor_auth):
		return  # staying on / turning on — nothing to guard
	if not policy.lock_system_setting("enable_two_factor_auth"):
		return  # already off (or a console-created desync) — not a 1→0 flip
	if not modes.passkey_as_second_factor:
		return  # passkey second factor not in use — no floor to protect
	frappe.throw(
		_(
			"Cannot disable Two Factor Authentication: it is the structural backstop for "
			"Passkey as Second Factor. The final login veto remains fail-closed, but the "
			"required defence-in-depth floor would be lost. Disable 'Passkey as Second Factor' in "
			"Passkey Settings first."
		),
		frappe.ValidationError,
	)
