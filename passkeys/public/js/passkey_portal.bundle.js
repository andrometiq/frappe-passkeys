// Portal pages: the /passkeys page, and the enforcement gate and nudge banner on every
// authenticated portal page. Portal pages have no frappe.ui.Dialog or desk confirm bundle,
// so this builds its own modal and confirm UI. Loads after passkey_common,
// passkey_manage_common and passkey_headless.
// eslint-env browser
(function () {
	"use strict";

	var C = window.frappe && window.frappe.passkeys_common;
	var M = window.frappe && window.frappe.passkeys_manage_common;
	if (!C || !M) return;
	var t = C.t;
	var METHODS = M.MANAGE_METHODS;
	var post = C.post;
	var el = M.el;
	var events = M.createEnrollmentEvents(post);
	var recordNudge = events.recordNudge;

	var mountRoot = document.getElementById("passkey-portal-root");
	var statusRoot = document.getElementById("passkey-portal-status");
	var isPasskeyPage = !!mountRoot;
	// On a page passkey_embed.js brought this to, the page's own styles can't be relied on.
	var embedClass = window.frappe.passkeys_embed ? " passkey-embed" : "";

	function headless() { return window.frappe.passkeys.headless; }

	// -------------------------------------------------------- self-contained modal
	// role=dialog + aria-modal + focus trap + Esc + focus return. A `static` modal (a blocking
	// gate) ignores Esc, and there is no backdrop click, so it cannot be dismissed. `focusLast`
	// starts on the last button (Cancel) for a risky action.
	function buildModal(cfg) {
		var restore = C.captureFocus(document);
		var overlay = el("div", "passkey-portal-overlay" + embedClass);
		var root = el("div", "passkey-dialog");
		root.setAttribute("role", "dialog");
		root.setAttribute("aria-modal", "true");
		var titleId = "passkey-portal-title-" + Date.now();
		root.setAttribute("aria-labelledby", titleId);
		var title = el("h4", "passkey-dialog-title", cfg.title);
		title.id = titleId;
		root.appendChild(title);
		var body = el("div", "passkey-dialog-body");
		root.appendChild(body);
		var actions = el("div", "passkey-dialog-actions");
		root.appendChild(actions);
		overlay.appendChild(root);

		function close() {
			if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
			document.removeEventListener("keydown", onKey, true);
			restore();
			if (cfg.onClose) cfg.onClose();
		}
		function onKey(e) {
			if (e.key === "Escape" && !cfg.static) {
				e.preventDefault();
				close();
				return;
			}
			if (e.key === "Tab") {
				var f = root.querySelectorAll("button, input, a[href], [tabindex]:not([tabindex='-1'])");
				if (!f.length) return;
				var first = f[0], last = f[f.length - 1];
				if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
				else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
			}
		}
		return {
			root: root, title: title, body: body, actions: actions, close: close,
			open: function () {
				(document.body || document.documentElement).appendChild(overlay);
				document.addEventListener("keydown", onKey, true);
				setTimeout(function () { var b = actions.querySelectorAll("button"); b = b[cfg.focusLast ? b.length - 1 : 0]; if (b) b.focus(); }, 0);
			},
		};
	}

	// ----------------------------------------------- confirm engine (sudo dance)
	function appendConfirmationContext(body, opts, passwordOnly) {
		var context = C.confirmationActionContext(opts.action, opts.actionLabel, opts.parameterSummary);
		var label = context.labelFromServer ? context.label : t(context.label);
		var action = el("p", "passkey-confirm-action");
		action.appendChild(el("strong", "", label));
		body.appendChild(action);
		body.appendChild(el("p", "passkey-confirm-lead", opts.action === "passkeys.manage"
			? t("To keep your account safe, confirm it's you before changing your passkeys.")
			: passwordOnly ? t("Enter your password to confirm this.") : t("Use your passkey to confirm this.")));
		if (!context.summary.length) return;
		var summary = el("div", "passkey-confirm-summary");
		summary.setAttribute("aria-label", t("Action details"));
		context.summary.forEach(function (row) {
			var line = el("div", "passkey-confirm-summary-row");
			if (row.label) line.appendChild(el("span", "passkey-confirm-summary-label", row.label));
			line.appendChild(el("span", "passkey-confirm-summary-value", row.value));
			summary.appendChild(line);
		});
		body.appendChild(summary);
	}

	// The controller the engine drives (contract: docs/custom-ui.md).
	function makeConfirmUI() {
		var modal = null;
		var pendingReject = null;
		var cancelCeremony = null;
		var passwordMessage = "";

		function freshModal() {
			var made = buildModal({ title: t("Confirm it's you"), onClose: function () {
				if (modal === made) modal = null;
				// A dismissal while a prompt is open cancels it; once the prompt has answered, the engine's cancel does.
				var reject = pendingReject;
				pendingReject = null;
				if (reject) reject(new C.ConfirmError(C.CONFIRM_CODES.USER_CANCELLED, t("Confirmation was cancelled.")));
				if (cancelCeremony) cancelCeremony();
			} });
			modal = made;
		}
		function settle(resolve, value) {
			if (!pendingReject) return;
			pendingReject = null;
			resolve(value);
		}
		function cancelLink() {
			return M.button("default", t("Cancel"), function () { if (modal) modal.close(); });
		}
		// What is being confirmed, and the line for the passkey prompt's progress and failures
		// (inside the aria-modal dialog: outside it they're pruned).
		function showContext(opts) {
			modal.body.innerHTML = "";
			modal.actions.innerHTML = "";
			appendConfirmationContext(modal.body, opts);
			(modal.msg = modal.body.appendChild(el("div", "passkey-confirm-msg"))).setAttribute("aria-live", "polite");
		}
		var ui = {
			// Also called again in the same ceremony, after a picked passkey prompt closed: the
			// dialog stays open and shows the choices again.
			chooseMethod: function (opts) {
				return new Promise(function (resolve, reject) {
					passwordMessage = "";
					cancelCeremony = opts.cancel || null;
					var reopened = !!modal;
					if (!reopened) freshModal();
					pendingReject = reject;
					showContext(opts);
					var first = modal.actions.appendChild(M.button("primary", t("Confirm with passkey"), function () { settle(resolve, "passkey"); }));
					if (opts.canPassword) {
						modal.actions.appendChild(M.button("default", t("Use your password instead"), function () { settle(resolve, "password"); }));
					}
					modal.actions.appendChild(cancelLink());
					if (reopened) first.focus();
					else modal.open();
				});
			},
			collectPassword: function (opts) {
				return new Promise(function (resolve, reject) {
					if (opts && opts.cancel) cancelCeremony = opts.cancel;
					var mustOpen = !modal; // the engine can open straight on the password prompt
					if (mustOpen) freshModal();
					pendingReject = reject;
					modal.body.innerHTML = "";
					appendConfirmationContext(modal.body, opts || {}, true);
					var label = el("label", "", t("Confirm your password to continue."));
					label.setAttribute("for", "passkey-portal-pw");
					var input = el("input", "form-control");
					input.type = "password";
					input.id = "passkey-portal-pw";
					input.autocomplete = "current-password";
					modal.body.appendChild(label);
					modal.body.appendChild(input);
					input.setAttribute("aria-invalid", passwordMessage ? "true" : "false");
					var error = el("div", "passkey-confirm-msg" + (passwordMessage ? " passkey-confirm-msg--error" : ""), passwordMessage);
					error.setAttribute("role", "alert");
					error.setAttribute("aria-live", "assertive");
					modal.msg = modal.body.appendChild(error);
					modal.actions.innerHTML = "";
					function submit() {
						var value = input.value;
						input.value = "";
						passwordMessage = "";
						input.setAttribute("aria-invalid", "false");
						// The engine says nothing until the answer: no red message stays up meanwhile.
						error.textContent = "";
						error.classList.remove("passkey-confirm-msg--error");
						settle(resolve, value);
					}
					modal.actions.appendChild(M.button("primary", t("Confirm"), submit));
					if (opts && opts.usePasskey) {
						modal.actions.appendChild(M.button("default", t("Use a passkey instead"), function () {
							if (!pendingReject) return;
							pendingReject = null; // the password step is over: its Confirm does nothing now
							passwordMessage = "";
							showContext(opts);
							modal.actions.appendChild(cancelLink());
							opts.usePasskey();
						}));
					}
					modal.actions.appendChild(cancelLink());
					input.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); submit(); } });
					if (mustOpen) modal.open();
					setTimeout(function () { input.focus(); }, 0);
				});
			},
			announce: function (message) {
				if (!modal || !modal.msg) return announce(message);
				modal.msg.textContent = message;
				modal.msg.classList.remove("passkey-confirm-msg--error"); // progress, not an error
			},
			// The passkey prompt closed without a passkey; the choices stay.
			promptClosed: function (opts) {
				ui.announce(opts.canPassword
					? t("No passkey was used. To try again, choose Confirm with passkey, or use your password instead.")
					: t("No passkey was used. To try again, choose Confirm with passkey."));
			},
			busy: function () {},
			passwordError: function (message) {
				passwordMessage = message;
				var box = modal && modal.body.querySelector(".passkey-confirm-msg");
				if (box) { box.textContent = message; box.classList.add("passkey-confirm-msg--error"); }
				var input = modal && modal.body.querySelector("#passkey-portal-pw");
				if (input) input.setAttribute("aria-invalid", "true");
			},
			done: function () {
				var region = document.getElementById(C.LIVE_REGION_ID);
				if (region) region.textContent = ""; // nothing stale stays in the page's live region
				pendingReject = null;
				cancelCeremony = null;
				if (!modal) return;
				var current = modal;
				modal = null;
				current.close();
			},
		};
		return ui;
	}
	// The portal's msgprint: titled and colored by the first message. The messages are
	// server-authored HTML, as msgprint renders them.
	function showServerMessages(messages) {
		var modal = buildModal({ title: messages[0].title || t("Message") });
		modal.title.className += " indicator " + (messages[0].indicator || "blue");
		messages.forEach(function (message) {
			var box = el("div", "passkey-server-message");
			box.innerHTML = String(message.message);
			modal.body.appendChild(box);
		});
		modal.actions.appendChild(M.button("primary", t("Close"), modal.close));
		modal.open();
	}
	var engine = C.createConfirmEngine({
		post: post, runGesture: C.getAssertion, ui: makeConfirmUI, translate: t, promptWithDialog: true,
		onServerMessages: showServerMessages,
	});
	// Any portal script (and the headless delete) can confirm through it.
	window.frappe.passkeys = window.frappe.passkeys || {};
	if (!window.frappe.passkeys.confirm) window.frappe.passkeys.confirm = engine.confirm;
	if (!window.frappe.passkeys.call) window.frappe.passkeys.call = engine.call;
	window.frappe.ui = window.frappe.ui || {};
	window.frappe.ui.passkey = window.frappe.ui.passkey || {};
	if (!window.frappe.ui.passkey.confirm) window.frappe.ui.passkey.confirm = window.frappe.passkeys.confirm;
	if (!window.frappe.ui.passkey.call) window.frappe.ui.passkey.call = window.frappe.passkeys.call;

	// ---------------------------------------------------------- card rendering
	function render() {
		mountRoot.innerHTML = "";
		C.ensureLiveRegion(document);
		mountRoot.appendChild(el("div", "passkey-cards-loading", t("Loading your passkeys…")));
		return Promise.all([post(METHODS.list, {}).catch(function () { return { ok: false }; }), M.loadAaguidMap()]).then(function (r) {
			mountRoot.innerHTML = "";
			var res = r[0];
			if (!res.ok) {
				mountRoot.appendChild(el("div", "passkey-cards-error", t("Couldn't load your passkeys."))).setAttribute("role", "alert");
				return;
			}
			var payload = C.unwrapMessage(res.body) || {};
			if (M.isImpersonated(window.frappe.boot && window.frappe.boot.passkeys)) {
				mountRoot.appendChild(M.impersonatedView(payload.credentials || [], r[1]));
				return;
			}
			if (!(payload.credentials || []).length) { mountRoot.appendChild(M.enrollmentPrompt(payload, addPasskey)); return; }
			mountRoot.appendChild(M.cardList(payload.credentials, r[1], function (vm) {
				return { onRename: function () { renameCard(vm); }, onDelete: function () { deleteCard(vm); } };
			}));
			mountRoot.appendChild(M.enrollmentPrompt(payload, addPasskey));
			mountRoot.appendChild(M.passkeyOnlyRow(payload, confirmPasskeyOnly));
		});
	}

	// Needs a single-use PASSKEY grant bound to {"enabled": <bool>}.
	function confirmPasskeyOnly(desired) {
		var modal = buildModal({ title: desired ? t("Stop using your password?") : t("Turn off passkey-only sign-in?"), focusLast: desired });
		modal.body.appendChild(el("p", "", desired
			? t("After this, only a passkey signs you in to this account; your password and email links won't. Keep at least two passkeys. If you lose all of them, ask your administrator to turn your password back on.")
			: t("Your password and other sign-in methods will work for your account again.")));
		modal.actions.appendChild(M.button(desired ? "danger" : "primary", desired ? t("Use passkeys only") : t("Turn off passkey-only sign-in"), function () {
			modal.close();
			setPortalStatus(t("Confirming it's you…"), "pending");
			engine.call(METHODS.setPasskeyOnly, { enabled: desired }).then(function () {
				setPortalStatus(desired ? t("Passkey-only sign-in is on.") : t("Passkey-only sign-in is off."), "success");
			}, function (err) {
				if (err && err.code === "user_cancelled") setPortalStatus("");
				else setPortalStatus((err && err.message) || t("Couldn't change passkey-only sign-in."), "error");
			}).then(render);
		}));
		modal.actions.appendChild(M.button("default", t("Cancel"), modal.close));
		modal.open();
	}

	function renameCard(vm) {
		var modal = buildModal({ title: t("Rename passkey") });
		var input = el("input", "form-control");
		input.type = "text";
		input.value = vm.label;
		input.placeholder = t(M.COPY.renamePlaceholder);
		input.setAttribute("aria-label", t(M.COPY.renamePrompt));
		modal.body.appendChild(el("label", "", t(M.COPY.renamePrompt)));
		modal.body.appendChild(input);
		modal.actions.appendChild(M.button("primary", t("Save"), function () {
			modal.close();
			setPortalStatus(t("Renaming passkey…"), "pending");
			headless().renameCredential(vm.name, input.value).then(function () {
				setPortalStatus(t("Passkey renamed."), "success");
				render();
			}, function (err) {
				setPortalStatus(err.message || t("Couldn't rename the passkey."), "error");
			});
		}));
		modal.actions.appendChild(M.button("default", t("Cancel"), modal.close));
		modal.open();
		setTimeout(function () { input.focus(); }, 0);
	}

	function deleteCard(vm) {
		var modal = buildModal({ title: t(M.COPY.deleteConfirmTitle), focusLast: true });
		modal.body.appendChild(el("p", "", M.format(t(vm.stale ? M.COPY.deleteStaleConfirmBody : M.COPY.deleteConfirmBody), [vm.label])));
		modal.body.appendChild(el("p", "", t(M.COPY.deleteConfirmSignOut)));
		modal.actions.appendChild(M.button("danger", t(M.COPY.deleteConfirmCta), function () {
			modal.close();
			setPortalStatus(t("Confirming it's you…"), "pending");
			headless().removeCredential(vm.name).then(function () {
				setPortalStatus(t("Passkey removed."), "success");
				render();
			}, function (err) {
				if (err && err.code === "user_cancelled") { setPortalStatus(""); return; }
				setPortalStatus((err && err.message) || t("Couldn't remove the passkey."), "error");
			});
		}));
		modal.actions.appendChild(M.button("default", t("Cancel"), modal.close));
		modal.open();
	}

	// `onResult(ok)` lets the enforcement gate stay open until enrollment succeeds; `status`
	// paints the progress (the gate's own line).
	function addPasskey(opts) {
		var onResult = (opts && opts.onResult) || function () {};
		var status = (opts && opts.status) || setPortalStatus;
		if (!navigator.credentials || typeof navigator.credentials.create !== "function") {
			status(t("This browser can't create passkeys."), "error");
			onResult(false);
			return;
		}
		status(t("Follow your device's prompt to add a passkey…"), "pending");
		headless().register({ flow: "explicit" }).then(function () {
			status(t("Passkey added."), "success");
			if (isPasskeyPage) render();
			onResult(true);
		}, function (err) {
			// A closed device prompt is no failure; the headless message is already translated.
			if (err && err.code === "user_cancelled") status(t(M.COPY.addCancelled), "pending");
			else status((err && err.message) || t(M.COPY.addFailed), "error");
			onResult(false);
		});
	}

	// ------------------------------------------------ enforcement + nudge boot
	// Runs on every authenticated portal page, so a portal-only user cannot skip it by
	// avoiding /passkeys. Enforcement outranks the nudge.
	function maybeEnforceOrNudge() {
		var b = window.frappe.boot && window.frappe.boot.passkeys;
		if (!b || b.enabled === false) return;
		C.detectCapabilities({ window: window }).then(function (caps) {
			var enf = M.enforcementDecision(b, caps);
			if (enf.show) {
				if (enf.notifyAdmin) events.reportIncapableOnce(b);
				if (enf.variant === "enforce") showEnforceModal(b, enf);
				else renderNudgeBanner(); // an incapable device under Degrade
				return;
			}
			// The post-QR upsell outranks the nudge: this sign-in just used a phone.
			var upsell = M.upsellDecision(b, caps, storageGet);
			clearUpsellFlag();
			if (upsell.showUpsell || M.nudgeDecision(b, caps).showNudge) renderNudgeBanner(upsell.showUpsell);
		}).catch(function () {});
	}

	// The post-login enforcement interstitial. Blocking: a static modal whose only exits are
	// enrolling, the incapable escape and sign-out.
	function showEnforceModal(b, enf) {
		var modal = buildModal({
			title: t(M.COPY.enforceTitle),
			static: enf.blocking === true,
			// Esc on a non-blocking gate is "Remind me later"; `_settled` stops a double count.
			onClose: function () {
				if (!enf.blocking && !modal._settled) { modal._settled = true; events.recordEnforcementDefer(b, enf); }
			},
		});
		modal.body.appendChild(el("p", "", t(enf.blocking ? M.COPY.enforceBodyBlocking : M.COPY.enforceBody)));
		modal.actions.appendChild(M.button("primary", t(M.COPY.nudgeCta), function () { enforceCreate(modal); }));
		if (!enf.blocking) {
			modal.actions.appendChild(M.button("default", M.format(t(M.COPY.enforceRemindLater), [enf.graceRemaining]), function () {
				events.recordEnforcementDefer(b, enf);
				modal._settled = true;
				modal.close();
			}));
		} else {
			// Only Block + Notify Admin notifies an administrator.
			var notifiesAdmin = (b.enforcement || {}).incapable_policy === "block_notify";
			modal.actions.appendChild(M.button("default", t(notifiesAdmin ? M.COPY.enforceContactAdmin : M.COPY.enforceCantSetUp), function () {
				onEnforceCantSetUp(b, modal);
			}));
			modal.actions.appendChild(M.button("default", t(M.COPY.enforceSignOut), signOut));
		}
		modal.open();
	}

	// A cancelled OS sheet must not dismiss a required gate. The gate covers the page, so its
	// progress and errors show in its own line; a success closes it, so that goes to the page.
	function enforceCreate(modal) {
		if (!modal.status) {
			var line = el("div", "passkey-portal-status");
			line.setAttribute("aria-live", "polite");
			modal.status = function (msg, kind) {
				if (kind === "success") return setPortalStatus(msg, kind);
				if (line.parentNode !== modal.body) modal.body.appendChild(line);
				paintStatus(line, msg, kind);
			};
		}
		addPasskey({ status: modal.status, onResult: function (ok) { if (ok) { modal._settled = true; modal.close(); } } });
	}

	// The blocking gate's escape: record it, then apply the incapable-device policy. Degrade
	// lets the user through (prompted again next page); Block + Notify Admin alerts the admin
	// and keeps the gate up with a notice.
	function onEnforceCantSetUp(b, modal) {
		events.reportIncapableOnce(b);
		if ((b.enforcement || {}).incapable_policy !== "block_notify") {
			modal._settled = true;
			modal.close();
			return;
		}
		modal.body.innerHTML = "";
		modal.title.textContent = t(M.COPY.enforceBlockedTitle);
		var notice = el("p", "", t(M.COPY.enforceBlockedNotice));
		notice.setAttribute("role", "alert");
		modal.body.appendChild(notice);
		modal.actions.innerHTML = "";
		modal.actions.appendChild(M.button("primary", t(M.COPY.enforceRetry), function () { enforceCreate(modal); }));
		modal.actions.appendChild(M.button("default", t(M.COPY.enforceSignOut), signOut));
	}

	// ------------------------------------------------------- portal nudge banner
	// A dismissible inline banner, never a modal; `isUpsell` offers this device after a QR sign-in.
	function renderNudgeBanner(isUpsell) {
		// /passkeys is the enrollment page itself: its empty state already offers the add.
		if (isPasskeyPage || document.getElementById("passkey-portal-nudge")) return;
		var host = document.querySelector(embedClass ? "body" : ".page_content, main, body");
		if (!host) return;
		var bar = el("div", "alert alert-info" + embedClass);
		bar.id = "passkey-portal-nudge";
		bar.setAttribute("role", "region");
		var title = t(isUpsell ? M.COPY.upsellTitle : M.COPY.nudgeTitle);
		bar.setAttribute("aria-label", title);
		bar.appendChild(el("strong", "", title));
		bar.appendChild(el("span", "", " " + t(isUpsell ? M.COPY.upsellBody : M.COPY.nudgeBody)));
		var acts = el("div", "passkey-nudge-actions");
		var optingOut = false, error = null;
		acts.appendChild(M.button("primary", t(M.COPY.nudgeCta), function () { location.href = "/passkeys"; }));
		var dismiss = function () { bar.remove(); if (window.frappe.show_alert) window.frappe.show_alert({ message: t("You can add a passkey any time in My Account, under Passkeys."), indicator: "blue" }); };
		acts.appendChild(M.button("default", t(M.COPY.nudgeLater), function () { recordNudge(M.NUDGE_EVENTS.DECLINED); dismiss(); }));
		// Opt-out is permanent, so the banner stays until the server has saved it; a failure
		// is shown in place and the buttons stay usable for a retry.
		acts.appendChild(M.button("default", t(M.COPY.nudgeNever), function () {
			if (optingOut) return;
			optingOut = true;
			recordNudge(M.NUDGE_EVENTS.OPT_OUT).then(function (res) {
				optingOut = false;
				if (res && res.ok) { dismiss(); return; }
				if (!error) {
					error = el("p", "passkey-nudge-error");
					error.setAttribute("role", "alert");
					bar.appendChild(error);
				}
				error.textContent = t(M.COPY.nudgeSaveFailed);
			});
		}));
		bar.appendChild(acts);
		host.insertBefore(bar, host.firstChild);
		recordNudge(M.NUDGE_EVENTS.SHOWN);
	}

	// /me (core's My Account): a Passkeys row after Reset Password, cloned to match either version's markup.
	function addAccountRow() {
		var b = window.frappe.boot && window.frappe.boot.passkeys;
		var reset = document.querySelector('.my-account-item-link a[href="/update-password"]');
		var row = reset && (reset.closest(".portal-section") || reset.closest(".col"));
		if (!b || b.enabled === false || !row || document.getElementById("passkey-account-row")) return;
		var copy = row.cloneNode(true);
		copy.id = "passkey-account-row";
		copy.querySelector("a").setAttribute("href", "/passkeys");
		var icon = copy.querySelector("use"); // v16's row has Reset Password's lock icon; v15's has none
		if (icon) icon.setAttribute("href", "#icon-key");
		copy.querySelectorAll(".my-account-item, .item-link-text").forEach(function (node) { node.textContent = t("Passkeys"); });
		var description = copy.querySelector(".my-account-item-desc");
		if (description) description.textContent = t("Sign in with your fingerprint, face or screen lock");
		row.parentNode.insertBefore(copy, row.nextSibling);
	}

	// --------------------------------------------------------------- utils
	function announce(msg) { C.announce(document, msg); }
	// Core's logout takes only POST from Frappe v16; on a refused request the gate stays up.
	function signOut() {
		post("logout").then(function (r) { if (r.ok) window.location.href = "/login"; }, function () {});
	}
	function storageGet(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
	function clearUpsellFlag() { try { localStorage.removeItem(M.UPSELL_FLAG_KEY); } catch (e) { /* storage unavailable */ } }

	// The status line above the /passkeys cards; elsewhere only the live region speaks.
	function setPortalStatus(msg, kind) {
		if (!statusRoot && mountRoot) {
			statusRoot = el("div", "passkey-portal-status");
			statusRoot.id = "passkey-portal-status";
			statusRoot.setAttribute("aria-live", "polite");
			mountRoot.parentNode.insertBefore(statusRoot, mountRoot);
		}
		if (!statusRoot) { if (msg) announce(msg); return; }
		paintStatus(statusRoot, msg, kind);
	}

	function paintStatus(node, msg, kind) {
		node.hidden = !msg;
		node.className = "passkey-portal-status" + (msg ? " passkey-portal-status--" + (kind || "pending") : "");
		node.setAttribute("role", kind === "error" ? "alert" : "status");
		node.textContent = msg;
	}

	// --------------------------------------------------------------- boot
	// Web pages on v15/v16 carry no app strings: merge the catalog before the first paint.
	C.loadAppTranslations().then(function () {
		if (isPasskeyPage) render();
		else addAccountRow();
		maybeEnforceOrNudge();
	});

	// Node test seam. The asset build defines `module` in the browser too; keep startup outside this if.
	if (typeof module === "object" && module.exports) {
		module.exports = { showEnforceModal: showEnforceModal, buildModal: buildModal, makeConfirmUI: makeConfirmUI, setPortalStatus: setPortalStatus, renderNudgeBanner: renderNudgeBanner, maybeEnforceOrNudge: maybeEnforceOrNudge, recordNudge: recordNudge };
	}
})();
