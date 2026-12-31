# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Passwordless passkey sign-in for another installed app that issues its own tokens, such
as a native app's OAuth or JWT login. A Python API only: nothing here is whitelisted, and no
session is minted; one the caller mints for the verified user in the same request counts as a
passkey sign-in. The caller exposes it through its own rate-limited guest endpoint and
issues its tokens for the returned user. Off unless Passkey Settings allows native apps.

``webauthn`` is imported lazily, through ``passkeys.engine``."""

import frappe
from frappe import _
from frappe.utils import cint, now_datetime

from passkeys import auth_hooks, ceremony, install, notifications, passkey, policy, session, state
from passkeys.errors import CeremonyExpired, UVSetupRequired, refuse_if_core_native
from passkeys.request_security import rate_limit

CEREMONY_TYPE = "native_login"


@rate_limit(limit=30, seconds=60)
def begin_authentication(client_binding: str | None = None) -> dict:
	"""Mint discoverable-credential assertion options and a single-use ceremony. No user is
	named. Pass a ``client_binding`` (a per-attempt secret the app keeps) to require the same
	value at :func:`verify_authentication`. Returns ``{state_id, options}``."""
	refuse_if_core_native()
	settings = _require_native_login()
	binding_sha256 = _binding_sha256(client_binding)
	from passkeys import engine

	rp_id, origins = passkey.require_rp(settings)
	options, challenge_b64 = engine.build_authentication_options(
		rp_id=rp_id, user_verification=policy.UV_WIRE["first_factor"]
	)
	state_id = state.store_ceremony(
		{
			"v": 1,
			"type": CEREMONY_TYPE,
			"challenge_b64": challenge_b64,
			"rp_id": rp_id,
			"origins": origins,
			"binding_sha256": binding_sha256,
			"created_at": now_datetime().isoformat(),
		}
	)
	return {"state_id": state_id, "options": options}


@rate_limit(limit=10, seconds=60)
def verify_authentication(state_id: str, credential: dict | str, client_binding: str | None = None) -> str:
	"""Verify a discoverable assertion against a :func:`begin_authentication` ceremony and
	return the verified user's name. The ceremony is single-use. The assertion must carry
	``userHandle`` and UV=1, on a credential whose user verification is set up. The sign
	count advances: a replay is refused, a regression is flagged (refused under
	``passkey_sign_count_hard_fail``).

	Raises ``CeremonyExpired`` (consumed, expired or unknown ``state_id``),
	``UnknownCredential``, ``UVSetupRequired`` (finish one browser sign-in first) or a
	uniform ``frappe.AuthenticationError``."""
	refuse_if_core_native()
	credential = ceremony.require_credential_dict(credential, _("Passkey could not be verified."))
	binding_sha256 = _binding_sha256(client_binding)

	record = state.consume_ceremony(state_id) if isinstance(state_id, str) and state_id else None
	if not record or record.get("type") != CEREMONY_TYPE:
		raise CeremonyExpired(_("That took too long — please try again."))
	if record.get("binding_sha256") != binding_sha256:
		raise frappe.AuthenticationError(_("Passkey could not be verified."))
	settings = _require_native_login()
	ceremony.enforce_request_host(record.get("origins") or [])

	cred, result, outcome = passkey.verify_first_factor(record, credential, settings)
	if outcome == policy.UV_SETUP:
		raise UVSetupRequired(_("Finish setting up this passkey with one browser sign-in first."))
	ceremony.advance_credential(
		cred.name, result, sign_count_hard_fail=bool(cint(settings.passkey_sign_count_hard_fail))
	)
	ceremony.require_current_rp(record, error=CeremonyExpired)
	frappe.local.flags.passkeys_verified_user = cred.user
	return cred.user


def require_passkey_sign_in(user: str, exception: type[Exception] = frappe.AuthenticationError) -> None:
	"""Call this before you issue a token or an API key for ``user``: those run no login hook. It
	raises ``exception`` and records the refusal when ``user`` signs in only with a passkey (their own
	switch, by role, or passkey as second factor with a usable passkey) and this request has not
	proved one through :func:`verify_authentication`. Everybody else passes."""
	if install.dormant() or session.is_passkey_sign_in(user):
		return
	if auth_hooks.get_password_login_restrictions(user) & {"passkey_only", "second_factor"}:
		notifications.record_refused_sign_in(user)
		frappe.throw(
			_("This account signs in with a passkey. Please use your passkey to continue."), exception
		)


def _require_native_login():
	"""Passkey Settings when both Login with Passkey and native apps are on; else the uniform
	refusal."""
	settings = frappe.get_cached_doc("Passkey Settings")
	if not (cint(settings.login_with_passkey) and cint(settings.get(session.NATIVE_APP_SETTING))):
		raise frappe.AuthenticationError(_("Passkey sign-in is not available."))
	return settings


def _binding_sha256(client_binding) -> str | None:
	if client_binding is not None and not isinstance(client_binding, str):
		raise frappe.AuthenticationError(_("Passkey could not be verified."))
	return state.binder_hash(client_binding)
