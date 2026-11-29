# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

import frappe
from frappe import _
from frappe.model.document import Document
from frappe.utils import cint
from frappe.utils.password import get_encryption_key

from passkeys import boot, policy, rp_admin, session, state, well_known
from passkeys.errors import refuse_if_core_native
from passkeys.passkeys.doctype.webauthn_user_handle.webauthn_user_handle import (
	lock_passkey_mode_floor,
)
from passkeys.session import ReadOnlyWhileImpersonated


class PasskeySettings(ReadOnlyWhileImpersonated, Document):
	def onload(self):
		self.set_onload("passkeys_preview_after_scan", boot.get_enforcement_preview_scan())

	def on_update(self):
		boot.enqueue_enforcement_preview()

	def validate(self):
		super().validate()
		self._enforce_passkey_only_login_guard()
		if self._any_mode_enabled():
			self._validate_enablement()
		else:
			self._validate_inactive_origins()
		self._validate_numeric_bounds()
		well_known.validate_association_settings(self)
		self._validate_second_factor_floor()
		self._warn_risky_combinations()
		self._warn_enforcement_risks()

	def _any_mode_enabled(self) -> bool:
		return bool(cint(self.login_with_passkey) or cint(self.passkey_as_second_factor))

	def _enforcing(self) -> bool:
		"""True when scope is not ``No one`` or System Managers are always included.
		Independent of whether Starting on has been reached."""
		return boot.is_enforcing(self)

	def _validate_enablement(self):
		"""Enabling any mode requires an importable webauthn, a resolved
		RP ID, HTTPS origins within the RP ID's scope, and a site encryption key."""
		if not policy.webauthn_available():
			frappe.throw(
				_(
					"Cannot enable passkeys: the 'webauthn' python package is not installed in this bench. Run bench setup requirements for the passkeys app first."
				)
			)
		if self._is_enabling_mode():
			policy.validate_webauthn_importable()
		policy.validate_rp_id_shape(self.passkey_rp_id)
		rp_id = policy.resolve_rp_id(self)
		if not rp_id:
			frappe.throw(
				_(
					"Cannot enable passkeys: no Relying Party ID resolves. Fix it one of two ways: set host_name in the site config (site_config.json) to this site's domain, or enter an explicit Passkey RP ID (a bare host name) in Passkey RP ID on the Relying Party tab. If you just set host_name, wait a minute and save again."
				)
			)
		policy.validate_origins(self, rp_id)
		policy.validate_app_origins(self)
		# Core's accessor creates and saves the key when site_config.json has none.
		if not get_encryption_key():
			frappe.throw(
				_(
					"Cannot enable passkeys: the encryption_key in this site's site_config.json is empty. Remove the empty entry so Frappe can create a new key, or restore the original key."
				)
			)

	def _is_enabling_mode(self) -> bool:
		previous = self.get_doc_before_save() or frappe.db.get_singles_dict("Passkey Settings")
		return any(
			cint(self.get(fieldname)) and not cint(previous.get(fieldname))
			for fieldname in ("login_with_passkey", "passkey_as_second_factor")
		)

	def _validate_inactive_origins(self):
		"""With every mode off, only a save that changes an RP setting checks the origins, so a
		stored origin a config change made invalid never blocks turning passkeys off."""
		if not any(self.has_value_changed(fieldname) for fieldname in policy.RP_SETTINGS_FIELDS):
			return
		policy.validate_rp_id_shape(self.passkey_rp_id)
		if self.passkey_origins:
			policy.validate_origins(self, policy.resolve_rp_id(self))
		if self.passkey_app_origins:
			policy.validate_app_origins(self)

	def _validate_numeric_bounds(self):
		for fieldname, minimum, maximum in (
			("passkey_max_per_user", 1, 100),
			("passkey_nudge_cooldown_days", 0, 365),
			("passkey_nudge_max_prompts", 0, 100),
			("passkey_enforce_grace_logins", 0, 100),
			("passkey_reauth_window", 1, 3600),
		):
			if not minimum <= cint(self.get(fieldname)) <= maximum:
				frappe.throw(
					_("'{0}' must be between {1} and {2}.").format(
						_(self.meta.get_label(fieldname)), minimum, maximum
					),
					frappe.ValidationError,
				)

	def _validate_second_factor_floor(self):
		"""The enforcement floor is structural — passkey second factor
		requires core two-factor auth to stay ON (direct password POSTs then
		face core's own OTP gate on every branch, with zero hook dependence).
		Runs under the mode lock ``validate`` took first and reads System Settings
		with locking reads, mirroring ``auth_hooks.guard_system_settings``."""
		if not cint(self.passkey_as_second_factor):
			return
		if not cint(self.login_with_passkey) and policy.lock_system_setting("disable_user_pass_login"):
			frappe.throw(
				_(
					"Passkey as Second Factor cannot be the only passkey mode while username/password login is disabled. Enable Login with Passkey or re-enable username/password login."
				),
				frappe.ValidationError,
			)
		if not policy.lock_system_setting("enable_two_factor_auth"):
			frappe.throw(
				_(
					"'Passkey as Second Factor' needs 'Enable Two Factor Auth' ticked in System Settings. Tick it there, or untick 'Passkey as Second Factor' and save again."
				)
			)
		if not frappe.db.exists("Role", {"two_factor_auth": 1, "disabled": 0}):
			frappe.msgprint(
				_(
					"No role has Two Factor Authentication enabled, so the two-factor backstop covers nobody. Consider enabling it for role 'All' in the Role list."
				),
				indicator="orange",
			)

	def _enforce_passkey_only_login_guard(self):
		"""Generalized disable-guard: no save may leave zero
		passkey-capable login modes while any user has passkey_only_login=1."""
		lock_passkey_mode_floor()
		if self._any_mode_enabled():
			return
		flagged = frappe.db.get_values(
			"WebAuthn User Handle",
			{"passkey_only_login": 1},
			"user",
			order_by=None,
			for_update=True,
			pluck=True,
		)
		if flagged:
			frappe.throw(
				_(
					"Cannot save: this would leave no passkey-capable login mode enabled while these users have passkey-only sign-in: {0}. Keep a passkey login mode enabled, or turn off Passkey-only sign-in on their User record (Passkeys section), or on their WebAuthn User Handle, then retry."
				).format(", ".join(flagged))
			)

	def _warn_risky_combinations(self):
		# non-blocking warnings — the save proceeds
		if cint(self.passkey_as_second_factor) and cint(
			frappe.db.get_single_value("System Settings", "disable_user_pass_login")
		):
			frappe.msgprint(
				_(
					"Passkey as Second Factor is unusable for enrolled users while username/password login is disabled: the app's password leg cannot start, and alternate login completions are final-vetoed. Keep Login with Passkey enabled as their usable route."
				),
				indicator="orange",
			)
		if self._any_mode_enabled() and not cint(self.passkey_notify_on_change):
			frappe.msgprint(
				_(
					"Passkey change notifications are off. They are the compensating control for credential registration hijack — leave them on outside mail-less development sites."
				),
				indicator="orange",
			)

	def _warn_enforcement_risks(self):
		"""Non-blocking heads-ups when a passkey is required (the save proceeds). Mirror
		the banner matrix in ``passkey_manage_common.bundle.js``."""
		if not self._enforcing():
			return
		# Privileged accounts are the first targets; leaving them out of a role list weakens it.
		if self.passkey_enforce_scope == "Selected roles" and not cint(
			self.passkey_enforce_privileged_always
		):
			frappe.msgprint(
				_(
					"System Managers aren't covered unless they hold one of the selected roles, and theirs are the accounts attackers try first. Tick 'Always require a passkey from System Managers' to include them."
				),
				indicator="orange",
			)
			# With no roles listed either, nobody is required.
			if not (self.passkey_enforce_roles or []):
				frappe.msgprint(
					_(
						"'Require a passkey from' is 'Selected roles' but no roles are listed, so it applies to nobody. Add the roles you want to require, or switch to 'All users'."
					),
					indicator="orange",
				)
		# Block + Notify can hard-lock genuinely incapable devices.
		if self.passkey_enforce_incapable == "Block + Notify Admin":
			frappe.msgprint(
				_(
					"'Device cannot create a passkey' is 'Block + Notify Admin': users on devices that cannot create a passkey (and cannot use a phone) will be blocked rather than nudged. Prefer 'Degrade to Nudge' if any users may be on older devices."
				),
				indicator="orange",
			)


@frappe.whitelist(methods=["POST"])
def get_resolved_rp_id() -> dict:
	"""The RP ID the server resolves right now, so the settings form shows server truth
	rather than guessing from the browser host."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_resolved_rp_id", 30, 60)
	settings = frappe.get_cached_doc("Passkey Settings")
	rp_id = policy.resolve_rp_id(settings)
	return {
		"rp_id": rp_id,
		"site_rp_id": policy.get_site_rp_id(settings),
		"configured_site_origin": policy.resolve_site_origin(rp_id or ""),
	}


@frappe.whitelist(methods=["POST"])
def get_security_posture() -> dict:
	"""The security-posture verdict for the Passkey Settings page (``posture.py``)."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_security_posture", 30, 60)
	from passkeys import posture

	return posture.build_posture()


@frappe.whitelist(methods=["POST"])
def get_settings_context() -> dict:
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_settings_context", 30, 60)
	return boot.settings_banner_context()


@frappe.whitelist(methods=["POST"])
def recalculate_enforcement_preview() -> dict:
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("recalculate_enforcement_preview", 3, 60)
	after_scan = boot.get_enforcement_preview_scan()
	if not boot.enqueue_enforcement_preview():
		frappe.throw(
			_(
				"The enforcement preview recount could not start because the job queue is full. Try again later."
			),
			frappe.QueueOverloaded,
		)
	return {"after_scan": after_scan}


@frappe.whitelist(methods=["POST"])
def count_enforcement_draft(draft: object) -> dict:
	"""Count the form's unsaved enforcement choice in the background; poll
	``get_enforcement_preview`` with the returned signature."""
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("count_enforcement_draft", 20, 60)
	queued = boot.count_enforcement_draft(draft)
	if queued is None:
		frappe.throw(
			_("The count could not start because the job queue is full. Try again later."),
			frappe.QueueOverloaded,
		)
	return queued


@frappe.whitelist(methods=["POST"])
def get_enforcement_preview(signature: object) -> dict | None:
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_enforcement_preview", 30, 60)
	return boot.get_enforcement_preview(signature)


@frappe.whitelist(methods=["POST"])
def get_rp_id_change_impact(
	rp_id: str, passkey_origins: str | None = None, passkey_app_origins: str | None = None
) -> dict:
	refuse_if_core_native()
	frappe.only_for("System Manager")
	state.rate_limit_user("get_rp_id_change_impact", 30, 60)
	return rp_admin.rp_id_change_impact(rp_id, passkey_origins, passkey_app_origins)


@frappe.whitelist(methods=["POST"])
def remove_stale_passkeys(site_rp_id: str) -> dict:
	refuse_if_core_native()
	frappe.only_for("System Manager")
	session.refuse_impersonated_session()
	state.rate_limit_user("remove_stale_passkeys", 3, 60)
	return rp_admin.remove_stale_passkeys(site_rp_id)
