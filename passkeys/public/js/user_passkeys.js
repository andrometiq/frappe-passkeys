// The "Passkeys" section on the Desk User form, rendered into the passkeys_html Custom
// Field (install.sync_user_form_section). Own form: interactive cards; another user's
// (System Manager): the inventory with its lost-device steps, plus enforcement recovery.
// eslint-env browser
// Core's user.js and other apps' User scripts run in one function with this file: keep names local.
// The leading ";" stops a script before this one that ends without one from calling this function.
;(function () {
	frappe.ui.form.on("User", {
		refresh: function (frm) {
			var htmlField = frm.fields_dict.passkeys_html;
			if (!htmlField) return; // the section's Custom Fields are not installed

			// Hiding the section's only control makes Frappe collapse the empty section.
			function hideSection() {
				frm.toggle_display("passkeys_html", false);
				frm.refresh_field("passkeys_html");
			}

			var manage = frappe.passkeys && frappe.passkeys.manage; // absent when the app's files didn't load
			var boot = frappe.boot.passkeys;
			// Both modes off, or a dormant app (no boot payload): no section.
			if (frm.is_new() || !manage || !boot || boot.enabled === false) return hideSection();

			var isSelf = frm.doc.name === frappe.session.user;
			if (!isSelf && !frappe.user.has_role("System Manager")) return hideSection();

			// The HTML control has no df.options, so its own refresh never clobbers this DOM.
			frm.toggle_display("passkeys_html", true);
			frm.refresh_field("passkeys_html");
			var host = htmlField.$wrapper.get(0);
			host.innerHTML = "";

			var root = document.createElement("div");
			if (isSelf) {
				root.className = "passkey-cards-root";
				host.appendChild(root);
				manage.renderCards(root, { root: root });
				if (!frm._passkey_change_bound) {
					frm._passkey_change_bound = true;
					// Keep the section fresh after an add / rename / delete elsewhere.
					document.addEventListener("passkey:changed", function onChange() {
						var wrapper = frm.fields_dict.passkeys_html.$wrapper.get(0);
						if (!wrapper.isConnected) {
							document.removeEventListener("passkey:changed", onChange);
							return;
						}
						var cards = wrapper.querySelector(".passkey-cards-root");
						if (cards) manage.renderCards(cards, { root: cards });
					});
				}
			} else {
				root.className = "passkey-admin-inventory";
				host.appendChild(root);
				renderInventory(root, frm.doc.name);
				if (frm.doc.enabled && frm.doc.name !== "Administrator" && !M.isImpersonated(boot)) {
					host.appendChild(setupLinkRow(frm.doc.name));
				}
				var enforcementRoot = document.createElement("div");
				enforcementRoot.className = "passkey-admin-enforcement";
				host.appendChild(enforcementRoot);
				renderEnforcementAdmin(enforcementRoot, frm.doc.name, boot);
			}
		},
	});

	// ----------------------------------------------- another user's section (System Manager)
	// Built on the desk bundles' helpers, which load before any form script.
	var C = frappe.passkeys_common;
	var M = frappe.passkeys_manage_common;

	function t(text) { return C.t(text); }
	function boot() { return frappe.boot.passkeys || {}; }
	function cint(v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; }

	// English source strings; N_() marks them for the translation template, the renderer translates them.
	function N_(source) { return source; }
	var COPY = {
		enforceAdminHeading: N_("Passkey requirement"),
		enforceAdminExempt: N_("Exempt from the passkey requirement"),
		enforceAdminUnexempt: N_("Remove the exemption"),
		enforceAdminReset: N_("Reset skips"),
		enforceAdminGrace: N_("Skips used: {0} of {1} ({2} left)."),
		enforceAdminStateExempt: N_("Exempt: no passkey needed"),
		enforceAdminStateEnforced: N_("Passkey required, not added yet"),
		enforceAdminStateSatisfied: N_("Passkey required, added"),
		enforceAdminStateNotScope: N_("Passkey not required"),
		enforceAdminExemptDone: N_("{0} no longer needs a passkey."),
		enforceAdminUnexemptDone: N_("Exemption removed: {0} needs a passkey again."),
		enforceAdminResetDone: N_("Skips reset: {0} left."),
		enforceAdminFailed: N_("Couldn't update this user's passkey requirement — please try again."),
	};

	// show_alert renders HTML and speaks for itself; these messages carry user ids, so they are escaped.
	function toast(message) {
		frappe.show_alert({ message: C.escapeHtml(message), indicator: "green" });
	}

	// Read from the DocTypes directly (list_credentials returns only the session user's rows), with
	// the lost-device steps: Disable on each enabled passkey, and Allow password sign-in again for a
	// passkey-only user. The DocTypes refuse an impersonated session's writes, so it gets neither.
	function renderInventory(container, user) {
		if (!container) return;
		container.innerHTML = "";
		var canWrite = !M.isImpersonated(boot());
		var rerender = function () { renderInventory(container, user); };
		return Promise.all([
			frappe.db.get_list("WebAuthn Credential", {
				filters: { user: user },
				fields: ["name", "label", "rp_id", "enabled", "flagged", "flagged_reason", "backup_state", "backup_eligible", "aaguid", "last_used_at", "creation"],
				order_by: "creation asc",
				limit: 200,
			}),
			M.loadAaguidMap(),
			canWrite && frappe.db.get_value("WebAuthn User Handle", { user: user }, ["name", "passkey_only_login"]),
		]).then(function (r) {
			var creds = r[0] || [];
			var handle = (r[2] && r[2].message) || {};
			if (!creds.length) {
				container.appendChild(M.el("div", "passkey-cards-empty-admin", t("This user has no passkeys.")));
			} else {
				container.appendChild(M.cardList(creds, r[1], function (vm) {
					if (!canWrite || !vm.enabled) return null;
					return { onDisable: function () { disableCredential(vm, user, rerender); } };
				}, boot().site_rp_id));
			}
			if (handle.passkey_only_login) container.appendChild(passkeyOnlyAdminRow(user, handle.name, rerender));
			if (!canWrite || !creds.length) return;
			var link = M.el("a", "passkey-admin-link", t("Open all of this user's passkeys →"));
			link.href = "/app/webauthn-credential?user=" + encodeURIComponent(user);
			container.appendChild(link);
		});
	}

	// frappe.client.set_value runs the controller: the sign-out, the owner's email, the green toast,
	// and the refusal for the last passkey of a passkey-only user.
	function disableCredential(vm, user, rerender) {
		var body = M.format(t("It stops working for sign-in right away, and {0} is signed out everywhere. " +
			"You can turn it back on later from the passkey's record."), [user]);
		frappe.warn(C.escapeHtml(M.format(t("Disable {0}?"), [vm.label])), C.escapeHtml(body), function () {
			frappe.db.set_value("WebAuthn Credential", vm.name, "enabled", 0).then(rerender, rerender);
		}, t("Disable passkey"));
	}

	// A passkey-only user who lost every passkey can't sign in until this is off.
	function passkeyOnlyAdminRow(user, handleName, rerender) {
		var row = M.el("div", "passkey-admin-passkey-only");
		row.appendChild(M.el("div", "", t("Passkey-only sign-in: On")));
		row.appendChild(M.el("div", "small text-muted", M.format(t("{0} can sign in only with a passkey."), [user])));
		row.appendChild(M.button("default", t("Allow password sign-in again"), function () {
			var body = M.format(t("{0} can then sign in with any other method their account has, such as a " +
				"password or an email link, where this site allows them. This doesn't set a password. Make sure " +
				"it's really them first: a lost-device story is also how attackers get an administrator to " +
				"weaken an account."), [user]);
			frappe.warn(t("Allow password sign-in again?"), C.escapeHtml(body), function () {
				frappe.db.set_value("WebAuthn User Handle", handleName, "passkey_only_login", 0).then(function () {
					toast(M.format(t("Passkey-only sign-in is off for {0}."), [user]));
					rerender();
				}, rerender);
			}, t("Allow password sign-in"));
		}));
		return row;
	}

	// A lost phone: a one-time link that adds a passkey. The server asks this System Manager for
	// their own passkey first.
	function setupLinkRow(user) {
		var row = M.el("div", "passkey-admin-setup-link");
		row.appendChild(M.button("default", t("Create a passkey setup link"), function () {
			var body = M.format(t("Whoever opens the link can add a passkey to {0} and then sign in as them. Make sure " +
				"it's really them first, and give them the link yourself. It works once, for 30 minutes."), [user]);
			frappe.warn(t("Lost phone or passkey?"), C.escapeHtml(body), function () {
				frappe.passkeys.call("passkeys.api.setup_link.create_setup_link", { user: user }).then(function (link) {
					showSetupLink(user, link);
				}, function (error) {
					if (error && error.code === "user_cancelled") return;
					frappe.msgprint({ title: t("Passkeys"), message: C.escapeHtml((error && error.message) || t("Couldn't create the link.")), indicator: "orange" });
				});
			}, t("Create the link"));
		}));
		return row;
	}

	function showSetupLink(user, link) {
		var dialog = new frappe.ui.Dialog({
			title: M.format(t("Setup link for {0}"), [user]),
			fields: [{ fieldname: "url", fieldtype: "Small Text", read_only: 1, default: link.url }],
			primary_action_label: t("Copy link"),
			primary_action: function () { frappe.utils.copy_to_clipboard(link.url); },
		});
		dialog.set_df_property("url", "description", M.format(t("Works once, for {0} minutes. It isn't shown again."), [link.minutes]));
		dialog.show();
	}

	// ------------------------------------------------ admin enforcement recovery
	// Exemption and grace reset for ANOTHER user. Every endpoint re-checks
	// only_for("System Manager"); this is convenience, not the boundary.
	function adminCall(method, args) {
		return C.post(method, args).then(function (res) {
			if (res.ok) return C.unwrapMessage(res.body);
			throw new Error("enforcement_admin_call_failed");
		});
	}

	function renderEnforcementAdmin(container, user, bootObj) {
		if (!container) return;
		container.innerHTML = "";
		if (!M.shouldShowEnforcementAdmin(bootObj || boot())) return;
		return adminCall(M.MANAGE_METHODS.getUserEnforcementAdmin, { user: user }).then(function (view) {
			paintEnforcementAdmin(container, user, view);
		}).catch(function () {
			container.innerHTML = ""; // no permission or no network: render nothing
		});
	}

	// View-model for get_user_enforcement_admin.
	function enforcementAdminViewModel(state) {
		state = state || {};
		var exempt = state.exempt === true;
		var inScope = state.in_scope === true;
		var hasCred = cint(state.credential_count) > 0;
		var graceUsed = cint(state.grace_used);
		var indicator;
		if (exempt) indicator = { color: "green", textKey: "enforceAdminStateExempt" };
		else if (inScope && hasCred) indicator = { color: "green", textKey: "enforceAdminStateSatisfied" };
		else if (inScope) indicator = { color: "orange", textKey: "enforceAdminStateEnforced" };
		else indicator = { color: "gray", textKey: "enforceAdminStateNotScope" };
		return {
			exempt: exempt,
			inScope: inScope,
			graceUsed: graceUsed,
			graceTotal: cint(state.grace_total),
			graceRemaining: cint(state.grace_remaining),
			exemptButtonKey: exempt ? "enforceAdminUnexempt" : "enforceAdminExempt",
			nextExemptValue: !exempt,
			resetDisabled: graceUsed <= 0,
			indicator: indicator,
		};
	}

	function paintEnforcementAdmin(container, user, view) {
		container.innerHTML = "";
		var vm = enforcementAdminViewModel(view);
		var wrap = M.el("div", "passkey-enforcement-admin");
		wrap.appendChild(M.el("div", "passkey-enforcement-admin-title text-muted", t(COPY.enforceAdminHeading)));

		var status = M.el("div", "passkey-enforcement-admin-status");
		status.appendChild(M.el("span", "indicator-pill " + vm.indicator.color, t(COPY[vm.indicator.textKey])));
		wrap.appendChild(status);

		var graceText = M.format(t(COPY.enforceAdminGrace), [vm.graceUsed, vm.graceTotal, vm.graceRemaining]);
		wrap.appendChild(M.el("div", "passkey-enforcement-admin-grace small text-muted", graceText));

		var actions = M.el("div", "passkey-enforcement-admin-actions");
		function setBusy(isBusy) {
			actions.querySelectorAll("button").forEach(function (b) { b.disabled = isBusy; });
		}
		function act(method, args, doneMessage) {
			setBusy(true);
			adminCall(method, args).then(function (next) {
				paintEnforcementAdmin(container, user, next);
				toast(doneMessage(next));
			}).catch(function () {
				setBusy(false);
				frappe.msgprint({ title: t("Passkeys"), message: t(COPY.enforceAdminFailed), indicator: "orange" });
			});
		}
		actions.appendChild(M.button("default", t(COPY[vm.exemptButtonKey]), function () {
			var change = function () {
				act(M.MANAGE_METHODS.setUserExemption, { user: user, exempt: vm.nextExemptValue }, function (next) {
					return M.format(t(next.exempt ? COPY.enforceAdminExemptDone : COPY.enforceAdminUnexemptDone), [user]);
				});
			};
			// Exempting weakens the account, so it asks first; removing an exemption doesn't.
			if (vm.exempt) return change();
			var body = M.format(t("{0} won't be asked to add a passkey until you remove this exemption. " +
				"This is recorded in the Activity Log."), [user]);
			frappe.warn(t("Stop requiring a passkey?"), C.escapeHtml(body), change, t("Stop requiring"));
		}));

		var resetBtn = M.button("default", t(COPY.enforceAdminReset), function () {
			act(M.MANAGE_METHODS.resetEnforcementGrace, { user: user }, function (next) {
				return M.format(t(COPY.enforceAdminResetDone), [next.grace_total]);
			});
		});
		resetBtn.disabled = vm.resetDisabled;
		actions.appendChild(resetBtn);

		// The recovery endpoints refuse an impersonated session.
		if (!M.isImpersonated(boot())) wrap.appendChild(actions);
		container.appendChild(wrap);
	}

	// Node test seam: the browser evaluates this file without a CommonJS `module`.
	if (typeof module === "object" && module.exports) {
		module.exports = {
			COPY: COPY,
			enforcementAdminViewModel: enforcementAdminViewModel,
			renderInventory: renderInventory,
			renderEnforcementAdmin: renderEnforcementAdmin,
		};
	}
})();
