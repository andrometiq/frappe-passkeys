// The one line for a page this app doesn't render (docs/custom-ui.md, "One line for your own page"):
//   <script src="/assets/passkeys/js/passkey_embed.js" defer></script>
// Asks the server what this page needs and loads it. Browsers may keep this file for a long time, so
// it stays small and stable: everything that can change is in the bundles the server names.
// eslint-env browser
(function () {
	"use strict";

	function load(state) {
		var f = (window.frappe = window.frappe || {});
		if (state.boot) f.boot = Object.assign({}, f.boot, state.boot);
		state.css.forEach(function (href) {
			if (document.querySelector('link[href="' + href + '"]')) return;
			var link = document.createElement("link");
			link.rel = "stylesheet";
			link.href = href;
			document.head.appendChild(link);
		});
		state.js.forEach(function (src) {
			if (document.querySelector('script[src="' + src + '"]')) return;
			var script = document.createElement("script");
			script.src = src;
			script.async = false; // in order: each reads the ones before it
			document.head.appendChild(script);
		});
	}

	function check() {
		// A page Frappe renders already carries the reminder.
		if (window.frappe && window.frappe.boot && window.frappe.boot.passkeys) return Promise.resolve();
		return fetch("/api/method/passkeys.passkey.get_page_state", {
			credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" },
		}).then(function (response) { return response.ok ? response.json() : null; }).then(function (body) {
			if (body && body.message) load(body.message);
		}).catch(function () {}); // no app, no network: the page works as if this line weren't there
	}

	window.frappe = window.frappe || {};
	window.frappe.passkeys_embed = { check: check };
	if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", check);
	else check();
})();
