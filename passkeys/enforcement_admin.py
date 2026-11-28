# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""System-Manager-only enforcement recovery endpoints for the User form's Passkeys
section: a per-user exemption (a ``__passkeys`` flag, so Role Profile syncs cannot drop it),
a grace-counter reset, and the section's read view-model. Folds into
``frappe/passkey.py`` on the core merge."""

import frappe
from frappe import _
from frappe.utils import cint

from passkeys import boot, ceremony, notifications, request_security, session, state
from passkeys.errors import refuse_if_core_native


def _require_user(user: str) -> str:
	user = (user or "").strip()
	if not user or not frappe.db.exists("User", user):
		frappe.throw(_("No such user: {0}").format(user or _("(empty)")))
	return user


def admin_enforcement_view(user: str) -> dict:
	"""The user's exemption, grace usage and enforcement scope, as the section paints it."""
	settings = frappe.get_cached_doc("Passkey Settings")
	credential_count = ceremony.count_usable_credentials(user)
	verdict = boot.build_enforcement(user, settings, credential_count)
	return {
		"user": user,
		"effective": verdict["effective"],
		"enforcing": boot.is_enforcing(settings),
		"in_scope": verdict["in_scope"],
		"exempt": boot.is_exempt(user),
		"grace_used": cint(boot.get_enforcement_state(user)["grace_used"]),
		"grace_total": cint(verdict["grace_total"]),
		"grace_remaining": cint(verdict["grace_remaining"]),
		"credential_count": cint(credential_count),
	}


@frappe.whitelist(methods=["POST"])
def get_user_enforcement_admin(user: str) -> dict:
	"""The per-user enforcement admin view-model."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_user_enforcement_admin", 60, 60)
	return admin_enforcement_view(_require_user(user))


@frappe.whitelist(methods=["POST"])
def set_user_exemption(user: str, exempt: object) -> dict:
	"""Exempt or un-exempt one user; idempotent. Returns the refreshed view-model."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	session.refuse_impersonated_session()
	state.rate_limit_user("set_user_exemption", 30, 3600)
	user = _require_user(user)
	is_exempt = request_security.parse_boolean(exempt, _("Exempt"))
	boot.set_exempt(user, is_exempt)
	notifications.record_risk_event(
		notifications.RISK_ENFORCEMENT_EXEMPTION_GRANTED
		if is_exempt
		else notifications.RISK_ENFORCEMENT_EXEMPTION_REMOVED,
		user,
		f"Passkey enforcement exemption {'granted' if is_exempt else 'removed'} by {frappe.session.user}",
	)
	return admin_enforcement_view(user)


@frappe.whitelist(methods=["POST"])
def reset_enforcement_grace(user: str) -> dict:
	"""Restore one user's full grace budget. Returns the refreshed view-model."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	session.refuse_impersonated_session()
	state.rate_limit_user("reset_enforcement_grace", 30, 3600)
	user = _require_user(user)
	boot.clear_enforcement_state(user)
	notifications.record_risk_event(
		notifications.RISK_ENFORCEMENT_GRACE_RESET,
		user,
		f"Passkey grace sign-ins reset by {frappe.session.user}",
	)
	return admin_enforcement_view(user)
