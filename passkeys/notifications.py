# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Out-of-band credential-change notices, risk-event telemetry and the admin advisory.
Folds into ``frappe/passkey.py`` on the core merge. Called from DocType events, so it
must not import ``webauthn``.

The add/remove/flag email is the compensating control for registration hijack
(``passkey_notify_on_change``); every change also writes an Activity Log row. Every
sender is exception-hardened: a mail or log failure never breaks a ceremony, a delete
or an admin save, except a database deadlock (``log_failure``)."""

from urllib.parse import urlsplit

import frappe
from frappe import _
from frappe.utils import cint, escape_html, get_datetime, now_datetime

from passkeys import policy
from passkeys.install import DEFAULTS_PARENT

RISK_FALLBACK_USED = "fallback_used"
RISK_EXTERNAL_LOGIN_ENROLLMENT = "external_login_enrollment"
RISK_PASSWORD_LOGIN_BY_PASSKEY_HOLDER = "password_login_by_passkey_holder"
RISK_ENFORCE_INCAPABLE = "enforce_incapable_device"
RISK_SIGN_OUT_INCOMPLETE = "sign_out_incomplete"
RISK_ENFORCEMENT_EXEMPTION_GRANTED = "enforcement_exemption_granted"
RISK_ENFORCEMENT_EXEMPTION_REMOVED = "enforcement_exemption_removed"
RISK_ENFORCEMENT_GRACE_RESET = "enforcement_grace_reset"
RISK_PASSKEY_ONLY_CLEARED = "passkey_only_cleared"
RISK_PASSKEY_ONLY_SET = "passkey_only_set"
RISK_PASSKEY_ONLY_BY_ROLE_STARTED = "passkey_only_by_role_started"
RISK_SIGN_IN_REFUSED = "sign_in_refused"
RISK_SETUP_LINK_CREATED = "setup_link_created"
RISK_SETUP_LINK_USED = "setup_link_used"

SIGN_OUT_RECOVERY_URL = (
	"https://andrometiq.github.io/frappe-passkeys/recovery.html#someone-may-be-using-the-account-right-now"
)

# At most one incapable-device admin email per user per day; the client guard resets on
# every page load.
INCAPABLE_NOTIFY_WINDOW_SEC = 24 * 60 * 60


def notify_credential_added(
	user: str, label: str, ip: str | None = None, *, is_conditional_create: bool = False
) -> None:
	""" "Passkey added" email + Activity Log, after a registration is persisted. A Conditional
	Create passkey (the browser saved it after a password sign-in) says so, so the user knows
	why it came; it still goes out, as the alarm for a hijacked account."""
	if is_conditional_create:
		body = _(
			"Your browser saved a passkey “{0}” for your account on {1}{2} after you signed in with"
			" your password. Next time you can sign in with it. If you didn't just sign in,"
			" remove it on your My Passkeys page{3} and change your password."
		)
	else:
		body = _(
			"A new passkey “{0}” was just added to your account on {1}{2}."
			" If this wasn't you, remove it on your My Passkeys page{3} and change your password"
			" immediately."
		)
	_safe(
		user,
		activity=("passkey_added", _("Passkey added: {0}").format(label)),
		subject=_("A passkey was added to your account"),
		body=body.format(escape_html(label), _site_label(), _ip_suffix(ip), _passkeys_page_link_suffix()),
	)


def notify_credential_removed(user: str, label: str, *, by_owner: bool, is_signed_out: bool = False) -> None:
	""" "Passkey removed" email + Activity Log; the email says whether the owner removed it, and
	whether the owner was signed out everywhere."""
	if by_owner:
		body = _(
			"The passkey “{0}” was removed from your account on {1} and no longer works there."
			" If your phone, computer or password manager still lists it, delete it there too."
			" If you didn't expect this, contact your administrator."
		)
	else:
		body = _(
			"An administrator removed the passkey “{0}” from your account on {1}. It no longer works"
			" there.{2} If your phone, computer or password manager still lists it, delete it there"
			" too. If you didn't expect this, contact your administrator."
		)
	_safe(
		user,
		activity=("passkey_removed", _("Passkey removed: {0}").format(label)),
		subject=_("A passkey was removed from your account"),
		body=body.format(escape_html(label), _site_label(), _signed_out_sentence(is_signed_out)),
	)


def notify_credential_disabled(user: str, label: str, *, is_signed_out: bool = False) -> None:
	""" "Passkey disabled" notice: a System Manager soft-disabled the credential."""
	_safe(
		user,
		activity=("passkey_disabled", _("Passkey disabled: {0}").format(label)),
		subject=_("A passkey on your account was disabled"),
		body=_(
			"The passkey “{0}” on your account was disabled by an administrator on {1}."
			" You can no longer sign in with it.{2} Contact your administrator if this was unexpected."
		).format(escape_html(label), _site_label(), _signed_out_sentence(is_signed_out)),
	)


def notify_credential_enabled(user: str, label: str) -> None:
	""" "Passkey enabled" notice: a System Manager turned a disabled credential back on."""
	_safe(
		user,
		activity=("passkey_enabled", _("Passkey enabled: {0}").format(label)),
		subject=_("A passkey on your account was enabled again"),
		body=_(
			"The passkey “{0}” on your account was enabled again by an administrator on {1}, so it signs"
			" in there again. If you didn't expect this, contact your administrator."
		).format(escape_html(label), _site_label()),
	)


def notify_credential_flagged(user: str, label: str, reason: str | None = None) -> None:
	""" "Passkey flagged" email + Activity Log: a sign-count regression, a possible clone."""
	_safe(
		user,
		activity=("passkey_flagged", _("Passkey flagged: {0} ({1})").format(label, reason or "anomaly")),
		subject=_("A passkey on your account was flagged"),
		body=_(
			"Your passkey “{0}” was flagged after a sign-in on {1}: it may have been copied."
			" If you don't recognize a recent sign-in, remove this passkey on your My Passkeys"
			" page{2} and contact your administrator."
		).format(escape_html(label), _site_label(), _passkeys_page_link_suffix()),
	)


def notify_passkey_only_changed(user: str, *, is_on: bool, by: str) -> None:
	"""Passkey-only sign-in turned on or off: an Activity Log row and an email either way, whoever
	made the change. On shuts the password out, off lets it back in."""
	if is_on:
		subject = _("Passkey-only sign-in was turned on for your account")
		body = _(
			"Passkey-only sign-in was turned on for your account on {0}: your password alone no longer"
			" signs you in there. If this wasn't you, contact your administrator."
		)
	else:
		subject = _("Passkey-only sign-in was turned off for your account")
		body = _(
			"Passkey-only sign-in was turned off for your account on {0}: your password signs you in"
			" there again. If this wasn't you, change your password and contact your administrator."
		)
	_safe(
		user,
		activity=(
			RISK_PASSKEY_ONLY_SET if is_on else RISK_PASSKEY_ONLY_CLEARED,
			f"Passkey-only sign-in turned {'on' if is_on else 'off'} by {by}",
		),
		subject=subject,
		body=body.format(_site_label()),
	)


def notify_passkey_only_by_role_started(user: str) -> None:
	"""A user covered by the passkey-only role rule added their first passkey, so from now on nothing
	else signs them in: an Activity Log row, an email to them, and one to the address Passkey Settings
	names. Sent whatever ``passkey_notify_on_change`` says."""
	record_risk_event(
		RISK_PASSKEY_ONLY_BY_ROLE_STARTED, user, f"{user} added a first passkey and now signs in only with it"
	)
	try:
		_send(
			user,
			_("You now sign in with your passkey only"),
			_(
				"You added a passkey to your account on {0}. Your role signs in only with a passkey there,"
				" so your password, one-time codes and email links no longer sign you in. Add a second"
				" passkey on another device{1}, so that a lost device doesn't lock you out. If this wasn't"
				" you, contact your administrator immediately."
			).format(_site_label(), _passkeys_page_link_suffix()),
		)
		address = frappe.db.get_single_value("Passkey Settings", "passkey_only_notify_address")
		if address:
			_queue_mail(
				[address],
				_("{0} now signs in with a passkey only").format(user),
				_(
					"{0} added their first passkey on {1}. Their role signs in only with a passkey there. If you"
					" didn't expect this, check with them, and disable the passkey on their User record."
				).format(escape_html(user), _site_label()),
			)
	except Exception as error:
		log_failure(error, title="passkeys: passkey-only-by-role email failed")


def notify_setup_link_created(user: str, by: str) -> None:
	"""A System Manager made a one-time setup link: an Activity Log row, and an email to the user and
	the address Passkey Settings names. The link itself is never emailed."""
	record_risk_event(
		RISK_SETUP_LINK_CREATED, user, f"One-time passkey setup link for {user} created by {by}"
	)
	body = _(
		"{0} created a one-time link on {1} that adds a passkey to the account {2}. It works once, for 30"
		" minutes. If you didn't expect this, contact your administrator immediately."
	).format(escape_html(by), _site_label(), escape_html(user))
	_send_setup_link_notice(user, _("A passkey setup link was created"), body)


def notify_setup_link_used(user: str, by: str) -> None:
	"""The link added a passkey: an Activity Log row, and an email to who made it and the address
	Passkey Settings names. The user gets the "passkey added" email."""
	record_risk_event(RISK_SETUP_LINK_USED, user, f"Setup link created by {by} added a passkey for {user}")
	body = _(
		"The one-time link {0} created on {1} was used: the account {2} has a new passkey. If a device"
		" was lost, disable its passkey now on the User record."
	).format(escape_html(by), _site_label(), escape_html(user))
	_send_setup_link_notice(by, _("A passkey setup link was used"), body)


def _send_setup_link_notice(user: str, subject: str, body: str) -> None:
	try:
		_send(user, subject, body)
		if address := frappe.db.get_single_value("Passkey Settings", "passkey_only_notify_address"):
			_queue_mail([address], subject, body)
	except Exception as error:
		log_failure(error, title="passkeys: setup-link email failed")


def record_refused_sign_in(user: str) -> None:
	"""An Activity Log row for a sign-in refused because ``user`` signs in only with a passkey. The
	refusal rolls the request back, so the row is written again after the rollback."""
	from passkeys import ceremony

	detail = f"Sign-in without a passkey refused for {user}"
	ip = ceremony.request_ip()

	def write():
		try:
			_activity_log(user, RISK_SIGN_IN_REFUSED, detail, status="Failed", ip_address=ip)
		except Exception as error:
			log_failure(error, title="passkeys: refused-sign-in audit failed")

	def write_after_rollback():
		write()
		frappe.db.commit()  # nosemgrep: frappe-manual-commit

	write()
	frappe.db.after_rollback.add(write_after_rollback)


def record_risk_event(event: str, user: str, detail: str | None = None) -> None:
	"""An Activity Log risk event; ``fallback_used`` also emails the user when
	``passkey_notify_password_fallback`` is on."""
	try:
		_activity_log(user, event, detail or event)
	except Exception as error:
		log_failure(error, title="passkeys: risk-event audit failed")
	try:
		if event == RISK_FALLBACK_USED and cint(
			frappe.db.get_single_value("Passkey Settings", "passkey_notify_password_fallback")
		):
			_send(
				user,
				_("A sign-in to your account switched to a one-time code"),
				_(
					"Your account has a passkey, but a sign-in on {0} with your password just switched to"
					" a one-time code (OTP) instead. If this wasn't you, change your password and review"
					" your account security."
				).format(_site_label()),
			)
	except Exception as error:
		log_failure(error, title="passkeys: risk-event email failed")


def record_enforcement_incapable(user: str, *, notify_admins: bool = True) -> None:
	"""Record an incapable-device report; under Block + Notify Admin also email the System
	Managers, at most once per user per :data:`INCAPABLE_NOTIFY_WINDOW_SEC`."""
	try:
		_activity_log(
			user, RISK_ENFORCE_INCAPABLE, f"Passkey enforcement: {user}'s device cannot create a passkey"
		)
	except Exception as error:
		log_failure(error, title="passkeys: enforcement-incapable audit failed")
	if not notify_admins:
		return
	try:
		frappe.db.get_value("User", user, "name", for_update=True)
		if _incapable_notified_recently(user):
			return  # admins already advised within the window; the Activity Log still recorded
		managers = [m for m in _system_manager_emails() if m and m != user]
		if managers:
			_queue_mail(
				managers,
				_("A user can't add a passkey for the passkey requirement"),
				_(
					"{0} must add a passkey to keep signing in, but says their device can't create one."
					" From the Passkeys section of their User record you can exempt them from the passkey"
					" requirement or reset their skips, or give them a hardware security key."
				).format(user),
			)
			_mark_incapable_notified(user)  # only after a dispatch — a manager-less site retries
	except Exception as error:
		log_failure(error, title="passkeys: enforcement-incapable email failed")


def record_sign_out_incomplete(user: str) -> None:
	"""Record that revoking a passkey of ``user`` may have left some of their sessions signed in,
	and email the System Managers."""
	record_risk_event(
		RISK_SIGN_OUT_INCOMPLETE, user, f"Passkey revoked; some of {user}'s sessions may still be signed in"
	)
	try:
		managers = _system_manager_emails()
		if managers:
			_queue_mail(
				managers,
				_("Some sessions may still be signed in after a passkey was revoked"),
				_(
					"A passkey of {0} was disabled or removed on {1}, but some of {0}'s sessions may"
					" still be signed in. Clear the site cache once it can be reached: see {2}."
				).format(escape_html(user), _site_label(), sign_out_recovery_link()),
			)
	except Exception as error:
		log_failure(error, title="passkeys: sign-out-incomplete email failed")


def log_failure(error: Exception, title: str) -> None:
	"""Log a failed audit row or email and carry on, except a deadlock: the database has then rolled
	back the whole transaction, so the request fails instead of answering as if its earlier writes
	stood."""
	if isinstance(error, frappe.QueryDeadlockError):
		raise error
	frappe.log_error(title=title)


def sign_out_recovery_link() -> str:
	return '<a href="{0}" target="_blank" rel="noopener noreferrer">{1}</a>'.format(
		SIGN_OUT_RECOVERY_URL, _("Someone may be using the account right now")
	)


def incapable_notify_key(user: str) -> str:
	return f"{user}_passkey_incapable_notified"


def _incapable_notified_recently(user: str) -> bool:
	raw = frappe.db.get_value(
		"DefaultValue",
		{"parent": DEFAULTS_PARENT, "defkey": incapable_notify_key(user)},
		"defvalue",
		for_update=True,
	)
	return bool(raw) and (now_datetime() - get_datetime(raw)).total_seconds() < INCAPABLE_NOTIFY_WINDOW_SEC


def _mark_incapable_notified(user: str) -> None:
	frappe.db.set_default(incapable_notify_key(user), now_datetime().isoformat(), parent=DEFAULTS_PARENT)


def _system_manager_emails() -> list[str]:
	"""Deliverable System Manager addresses (Administrator has no real inbox)."""
	from frappe.utils.user import get_system_managers

	return [m for m in get_system_managers(only_name=True) if m and "@" in m and m != "Administrator"]


def _safe(user: str, *, activity: tuple, subject: str, body: str) -> None:
	"""The Activity Log row, plus the email when ``passkey_notify_on_change`` is on; each
	independently exception-hardened."""
	try:
		_activity_log(user, activity[0], activity[1])
	except Exception as error:
		log_failure(error, title="passkeys: change-notification audit failed")
	try:
		if cint(frappe.db.get_single_value("Passkey Settings", "passkey_notify_on_change")):
			_send(user, subject, body)
	except Exception as error:
		log_failure(error, title="passkeys: change-notification email failed")


def _send(user: str, subject: str, message: str) -> None:
	email = frappe.db.get_value("User", user, "email") or user
	if not email or "@" not in email:
		return  # no deliverable address (system user) — Activity Log still recorded
	_queue_mail([email], subject, message)


def _queue_mail(recipients: list[str], subject: str, message: str) -> None:
	"""Queue the email. When it can't be queued (no outgoing account), drop the message Frappe
	added for the page, so the change that sent it doesn't read as failed; the caller logs it."""
	message_count = len(frappe.local.message_log)
	try:
		frappe.sendmail(recipients=recipients, subject=subject, message=message, now=False)
	except Exception:
		del frappe.local.message_log[message_count:]
		raise


def _activity_log(user: str, operation: str, subject: str, *, status="Success", ip_address=None) -> None:
	"""An Activity Log row; ``operation`` rides ``content`` because core's ``operation``
	field is a closed Select."""
	frappe.get_doc(
		{
			"doctype": "Activity Log",
			"subject": subject,
			"content": f"passkeys:{operation}",
			"user": user,
			"status": status,
			"ip_address": ip_address,
			"communication_date": now_datetime(),
		}
	).insert(ignore_permissions=True)


def _site_label() -> str:
	"""The address users open: ``host_name``'s host, else the site name (never a request header)."""
	origin = policy.configured_site_origin()
	return urlsplit(origin).netloc if origin else frappe.local.site


def _ip_suffix(ip: str | None) -> str:
	return " " + _("(from IP {0})").format(escape_html(ip)) if ip else ""


def _signed_out_sentence(is_signed_out: bool) -> str:
	return " " + _("You may need to sign in again.") if is_signed_out else ""


def _passkeys_page_link_suffix() -> str:
	"""A link to the My Passkeys page on ``host_name``, else nothing: a link built from the
	request's Host header would point wherever the requester said."""
	origin = policy.configured_site_origin()
	if not origin:
		return ""
	url = escape_html(f"{origin}/passkeys")
	return f' (<a href="{url}">{url}</a>)'
