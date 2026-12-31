// <passkey-login>: the "Use passkey" button for a page's own sign-in form. passkey_embed.js loads it
// for guests, after passkey_common and passkey_headless. Attributes: `label`, `redirect` (where to
// go after the sign-in; without it the page reloads) and `button-class` (the page's own style).
// eslint-env browser
(function () {
	"use strict";

	var f = window.frappe || {};
	var C = f.passkeys_common;
	if (!C || !window.customElements || window.customElements.get("passkey-login")) return;
	var t = C.t;

	function PasskeyLogin() { return Reflect.construct(HTMLElement, [], PasskeyLogin); }
	PasskeyLogin.prototype = Object.create(HTMLElement.prototype, { constructor: { value: PasskeyLogin } });
	Object.setPrototypeOf(PasskeyLogin, HTMLElement);

	PasskeyLogin.prototype.connectedCallback = function () {
		var element = this;
		if (element.firstChild) return; // moved, not new
		f.passkeys.headless.detectCapabilities().then(function (capabilities) {
			if (capabilities.supported && !element.firstChild) render(element);
		});
	};

	function render(element) {
		var button = document.createElement("button");
		button.type = "button";
		button.className = element.getAttribute("button-class") || "passkey-login-button";
		button.textContent = element.getAttribute("label") || t("Use passkey");
		var status = document.createElement("p");
		status.className = "passkey-login-status";
		status.setAttribute("role", "status");
		status.setAttribute("aria-live", "polite");
		status.hidden = true;
		element.appendChild(button);
		element.appendChild(status);
		button.addEventListener("click", function () { signIn(element, button, status); });
	}

	function signIn(element, button, status) {
		button.disabled = true;
		status.hidden = true;
		return f.passkeys.headless.login().then(function (result) {
			if (result.ok) return finish(element);
			button.disabled = false;
			status.textContent = describe(result);
			status.hidden = !status.textContent;
			if (result.kind === "uv_setup_required") status.appendChild(loginPageLink());
		});
	}

	// The page may take over by cancelling the event, as a single-page app does.
	function finish(element) {
		var event = new CustomEvent("passkey:signed-in", { bubbles: true, cancelable: true });
		if (!element.dispatchEvent(event)) return;
		var redirect = element.getAttribute("redirect");
		if (redirect) window.location.assign(redirect);
		else window.location.reload();
	}

	// One message per outcome; none says whether an account exists.
	function describe(result) {
		if (result.code === "user_cancelled") return "";
		if (result.kind === "uv_setup_required") return t("This passkey needs one more step. Sign in with it once on the login page:") + " ";
		if (result.reason === "network") return t("Couldn't reach the server — try again.");
		if (result.reason === "disabled") return t("Passkeys aren't available here right now.");
		if (result.kind === "unknown_credential") return t("That passkey isn't known here. Sign in another way.");
		return t("Couldn't sign in with a passkey. Try again, or sign in another way.");
	}

	function loginPageLink() {
		var link = document.createElement("a");
		link.href = "/login?redirect-to=" + encodeURIComponent(window.location.pathname);
		link.textContent = t("Login page");
		return link;
	}

	window.customElements.define("passkey-login", PasskeyLogin);

	if (typeof module === "object" && module.exports) module.exports = { render: render, signIn: signIn, describe: describe };
})();
