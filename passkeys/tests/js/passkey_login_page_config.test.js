// passkey_login_page_config.test.js — the /login render's mode flags.
//
// The page carries `frappe.boot.passkeys_login`, so boot() installs the second-factor
// interceptor at once, before translations, capability detection or any guest call. A
// rate-limited begin_login then keeps only the first-factor UI out: the password form still
// goes to the passkey step. Own process (node:test), so the bundle's BOOTED latch is fresh.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const C = require("../../public/js/passkey_common.bundle.js");

const realSetTimeout = global.setTimeout;
const tick = () => new Promise((resolve) => realSetTimeout(resolve, 0));
// Swallow the bundle's own boot timer: the test calls boot() itself.
global.setTimeout = function () { return 0; };
global.clearTimeout = function () {};

function fakeEl() {
	const node = {
		id: "", className: "", hidden: false, textContent: "", innerHTML: "", parentNode: null,
		_attrs: {}, children: [],
		setAttribute(k, v) { node._attrs[k] = String(v); },
		getAttribute(k) { return k in node._attrs ? node._attrs[k] : null; },
		removeAttribute(k) { delete node._attrs[k]; },
		appendChild(child) { child.parentNode = node; node.children.push(child); return child; },
		insertBefore(child) { return node.appendChild(child); },
		removeChild(child) { child.parentNode = null; return child; },
		addEventListener() {},
		querySelector() { return null; },
		querySelectorAll() { return []; },
	};
	return node;
}

const actions = fakeEl(); // core's .page-card-actions: where the passkey button would mount
const submitListeners = [];
global.document = {
	readyState: "complete", activeElement: null,
	getElementById() { return null; },
	createElement: fakeEl,
	querySelector(selector) { return selector === ".page-card-actions" ? actions : null; },
	querySelectorAll() { return []; },
	addEventListener(type, fn, capture) { if (type === "submit") submitListeners.push({ fn, capture }); },
	removeEventListener() {},
};
global.document.body = fakeEl();
global.document.documentElement = Object.assign(fakeEl(), { lang: "en" });

const posts = [];
global.fetch = function (url) {
	posts.push(url);
	return Promise.resolve({ ok: false, status: 429, json: () => Promise.resolve({ exc_type: "RateLimitExceededError" }) });
};
global.window = {
	frappe: {
		passkeys_common: C,
		boot: { passkeys_login: { enabled: true, modes: { first_factor: true, second_factor: true } } },
	},
	login: { login_handlers: {} },
	addEventListener() {},
	PublicKeyCredential: { getClientCapabilities: () => Promise.resolve({ conditionalGet: true }) },
};

const mod = require("../../public/js/passkey_login.bundle.js");

test("the page's flags install the second-factor step at once, and a rate-limited begin_login keeps it", async () => {
	window.frappe._passkey_login.boot();
	const root = global.document.documentElement;
	assert.strictEqual(root.getAttribute("data-passkeys-second-factor-ready"), "true", "installed before any await");
	assert.strictEqual(submitListeners.length, 1);
	assert.strictEqual(submitListeners[0].capture, true);
	assert.deepStrictEqual(posts, [], "no guest call stands before the interceptor");

	for (let i = 0; i < 8; i++) await tick();
	assert.deepStrictEqual(posts, ["/api/method/passkeys.passkey.begin_login"], "first factor still asks for options");
	assert.strictEqual(root.getAttribute("data-passkeys-second-factor-ready"), "true", "the 429 left the interceptor in place");
	assert.strictEqual(mod.state.sfInterceptor, submitListeners[0].fn);
	assert.strictEqual(mod.state.login.stateId, null);
	assert.deepStrictEqual(actions.children, [], "no passkey button without a ceremony");
});

test("second factor: the password goes to the server exactly as typed, spaces included", () => {
	const fields = { "#login_email": { value: " user@example.com " }, "#login_password": { value: " pass " } };
	const calls = [];
	const savedQuerySelector = global.document.querySelector;
	global.document.querySelector = (selector) => fields[selector] || null;
	window.frappe.call = (opts) => { calls.push(opts); return Promise.resolve(); };
	try {
		const form = {};
		let prevented = false;
		mod.state.sfInterceptor({
			target: { closest: (selector) => (selector === ".form-login" ? form : null) },
			preventDefault() { prevented = true; },
			stopImmediatePropagation() {},
		});
		assert.ok(prevented, "the passkey step took the submit");
		assert.strictEqual(calls.length, 1);
		assert.strictEqual(calls[0].method, "passkeys.passkey.login_with_password");
		assert.deepStrictEqual(calls[0].args, { usr: "user@example.com", pwd: " pass " }, "as core sends them: the login trimmed, the password not");
	} finally {
		global.document.querySelector = savedQuerySelector;
		delete window.frappe.call;
	}
});
