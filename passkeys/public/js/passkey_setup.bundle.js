// The /passkey-setup page: adds one passkey with the one-time link's token, which it takes from the
// URL fragment. It never signs anyone in. Loads after passkey_common.
// eslint-env browser
(function () {
	"use strict";

	var C = window.frappe && window.frappe.passkeys_common;
	if (!C || !document.getElementById("passkey-setup")) return;
	var t = C.t;
	var BEGIN = "passkeys.api.setup_link.begin_setup";
	var VERIFY = "passkeys.api.setup_link.verify_setup";
	var token = window.location.hash.slice(1);

	function byId(name) { return document.getElementById("passkey-setup-" + name); }

	function showStatus(message, kind) {
		var node = byId("status");
		node.hidden = !message;
		node.className = "passkey-portal-status passkey-portal-status--" + kind;
		node.setAttribute("role", kind === "error" ? "alert" : "status");
		node.textContent = message;
	}

	function send(method, body) {
		return C.post(method, body, {}).then(function (res) {
			if (res.ok) return C.unwrapMessage(res.body);
			var error = new Error(C.serverMessages(res.body) || t("Couldn't add a passkey — please try again."));
			error.isRefusal = true;
			throw error;
		});
	}

	function describe(error) {
		if (error.isRefusal) return error.message;
		if (error.name === "NotAllowedError" || error.name === "AbortError") return t("Passkey creation was cancelled.");
		if (error.name === "InvalidStateError") return t("This device already has a passkey for this account. Use it to sign in.");
		if (error.name === "NotSupportedError" || error.name === "SecurityError") return t("This browser can't create passkeys.");
		return t("Couldn't add a passkey — please try again.");
	}

	function open() {
		return send(BEGIN, { token: token }).then(function (begun) {
			byId("text").textContent = t("This adds a passkey to the account {0} on this device. Then you sign in with it.", [begun.options.user.name]);
			byId("add").hidden = false;
		}, function (error) {
			byId("text").textContent = "";
			showStatus(describe(error), "error");
		});
	}

	// Begins again on the click: the options of the first call may have expired.
	function add() {
		byId("add").disabled = true;
		showStatus(t("Follow your device's prompt to add a passkey…"), "pending");
		return send(BEGIN, { token: token }).then(function (begun) {
			return C.createCredential(begun.options).then(function (credential) {
				return send(VERIFY, { token: token, state_id: begun.state_id, credential: JSON.stringify(credential) });
			});
		}).then(function () {
			byId("text").textContent = "";
			byId("add").hidden = true;
			byId("login").hidden = false;
			showStatus(t("Passkey added. Sign in with it now."), "success");
		}, function (error) {
			byId("add").disabled = false;
			showStatus(describe(error), "error");
		});
	}

	if (window.history.replaceState) window.history.replaceState(null, "", window.location.pathname);
	byId("add").addEventListener("click", add);
	var ready = C.loadAppTranslations().then(open);

	if (typeof module === "object" && module.exports) module.exports = { ready: ready, add: add };
})();
