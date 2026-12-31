# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""One-time setup links for a user who lost their passkey: a System Manager creates one after a
passkey confirmation, and whoever opens it can add one passkey to that user's account, nothing else.
No session is ever minted. ``webauthn`` is imported lazily, through ``passkeys.engine``."""

import frappe
from frappe import _
from frappe.utils import cint, now_datetime

from passkeys import ceremony, notifications, policy, state
from passkeys.api import registration
from passkeys.confirm import passkey_protected
from passkeys.errors import CeremonyExpired, CeremonyFailed, refuse_if_core_native
from passkeys.request_security import rate_limit

CEREMONY_TYPE = "setup_link"
SETUP_PAGE = "/passkey-setup"


@frappe.whitelist(methods=["POST"])
def create_setup_link(user: str) -> dict:
	"""``{url, minutes}`` of a link that adds one passkey to ``user``'s account. The token is in the
	URL's fragment, which browsers never send, so it reaches no server or proxy log."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	return _create_confirmed(user=user)


@passkey_protected(
	action="passkeys.create_setup_link",
	bind_params=["user"],
	display_label="Create a passkey setup link",
	display_params={"user": "User"},
)
def _create_confirmed(user: str) -> dict:
	state.rate_limit_user("create_setup_link", 20, 3600)
	settings = frappe.get_cached_doc("Passkey Settings")
	registration.require_any_login_mode(settings)
	origin = _get_page_origin(settings)
	# Administrator is the emergency way in: a System Manager must not be able to become it.
	if user in ("Administrator", "Guest") or not cint(frappe.db.get_value("User", user, "enabled")):
		frappe.throw(
			_("A setup link needs an enabled user other than Administrator."), frappe.ValidationError
		)
	token = state.store_setup_link(
		{"v": 1, "user": user, "created_by": frappe.session.user, "created_at": str(now_datetime())}
	)
	notifications.notify_setup_link_created(user, frappe.session.user)
	return {"url": f"{origin}{SETUP_PAGE}#{token}", "minutes": state.SETUP_LINK_TTL // 60}


@frappe.whitelist(allow_guest=True, methods=["POST"])  # nosemgrep: guest-whitelisted-method
@rate_limit(limit=20, seconds=60)
def begin_setup(token: object):
	"""Creation options for the link's user. The link stays valid until a passkey is added, so a mail
	or chat program that opens it doesn't use it up."""
	refuse_if_core_native()
	link = _require_live_link(state.get_setup_link(token) if isinstance(token, str) else None)
	settings = frappe.get_cached_doc("Passkey Settings")
	registration.require_any_login_mode(settings)
	options, record = registration.build_creation(settings, link["user"], "explicit")
	# The user may have no other way in: the new passkey must be able to sign in by itself.
	options["authenticatorSelection"]["userVerification"] = "required"
	state_id = state.store_ceremony(
		{
			**record,
			"type": CEREMONY_TYPE,
			"link_sha256": state.setup_link_hash(token),
			"binder_sha256": state.binder_hash(state.set_binder_cookie()),
		}
	)
	return {"state_id": state_id, "options": options}


@frappe.whitelist(allow_guest=True, methods=["POST"])  # nosemgrep: guest-whitelisted-method
@rate_limit(limit=10, seconds=60)
def verify_setup(token: object, state_id: str, credential: object):
	"""Verify the creation response, spend the link and save the passkey. The user then signs in with
	it on the login page. Refusals carry their message, for the page to show."""
	refuse_if_core_native()
	credential = ceremony.require_credential_dict(
		credential, _("Passkey registration could not be verified."), error=CeremonyFailed
	)
	record = state.consume_ceremony(state_id)
	if not record or record.get("type") != CEREMONY_TYPE:
		frappe.throw(_("That took too long — please try again."), CeremonyExpired)
	if (
		not isinstance(token, str)
		or record.get("link_sha256") != state.setup_link_hash(token)
		or not state.binder_matches(record.get("binder_sha256"))
	):
		frappe.throw(_("Passkey registration could not be verified."), CeremonyFailed)
	settings = frappe.get_cached_doc("Passkey Settings")
	registration.require_any_login_mode(settings)
	ceremony.enforce_request_host(record.get("origins") or [], error=CeremonyFailed)
	doc = registration.verify_creation(credential, record, None)
	if not doc.uv_initialized:
		frappe.throw(
			_("Use a fingerprint, face, PIN or screen lock when you add the passkey."), CeremonyFailed
		)

	link = _require_live_link(state.consume_setup_link(token))
	registration.save_credential(doc, settings, record)
	notifications.notify_setup_link_used(link["user"], link["created_by"])
	return {"user": link["user"]}


def _require_live_link(link: dict | None) -> dict:
	"""The link, unless it is unknown, used or expired, its user is disabled, or the user got a
	passkey since it was made (an earlier link was used). The User lock makes two links of one user
	take turns."""
	user = link and link["user"]
	if link and frappe.session.user not in ("Guest", user):
		frappe.throw(
			_("You are signed in as someone else. Sign out, then open the link again."), CeremonyFailed
		)
	if (
		not link
		or not ceremony.lock_enabled_user(user)
		or frappe.db.get_value(
			"WebAuthn Credential",
			{"user": user, "creation": (">=", link["created_at"])},
			"name",
			for_update=True,
		)
	):
		frappe.throw(
			_("This link was already used or has expired. Ask your administrator for a new one."),
			CeremonyExpired,
		)
	return link


def _get_page_origin(settings) -> str:
	rp_id = policy.get_site_rp_id(settings)
	origins = policy.resolve_origins(settings, rp_id) if rp_id else []
	if not origins:
		frappe.throw(_("Passkeys are not configured for this site."), frappe.ValidationError)
	return origins[0]
