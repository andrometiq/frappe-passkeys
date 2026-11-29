// passkey_login_flags_fallback.test.js — a /login page without the render's mode flags.
//
// When `frappe.boot.passkeys_login` is missing (another base template, or an app that replaced
// context.boot), begin_login supplies the flags, as it did before the page carried them; flags that
// say `enabled: false` still remove the bundle without a call. Own process (node:test), so the
// bundle's BOOTED latch starts fresh; each test reloads the bundle.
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

const submitListeners = [];
global.document = {
	readyState: "complete", activeElement: null,
	getElementById() { return null; },
	createElement: fakeEl,
	querySelector() { return null; },
	querySelectorAll() { return []; },
	addEventListener(type, fn, capture) { if (type === "submit") submitListeners.push({ fn, capture }); },
	removeEventListener(type, fn) {
		const index = submitListeners.findIndex((listener) => listener.fn === fn);
		if (index >= 0) submitListeners.splice(index, 1);
	},
};
global.document.body = fakeEl();
global.document.documentElement = Object.assign(fakeEl(), { lang: "en" });

const posts = [];
let beginLogin = null;
global.fetch = function (url) {
	posts.push(url);
	return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: beginLogin }) });
};
global.window = {
	frappe: { passkeys_common: C },
	login: { login_handlers: {} },
	addEventListener() {},
	PublicKeyCredential: { getClientCapabilities: () => Promise.resolve({}) },
};

function bootBundle() {
	delete require.cache[require.resolve("../../public/js/passkey_login.bundle.js")];
	const mod = require("../../public/js/passkey_login.bundle.js");
	window.frappe._passkey_login.boot();
	return mod;
}

test("without the page's flags, begin_login supplies them and the second-factor step is installed", async () => {
	beginLogin = { enabled: true, modes: { first_factor: false, second_factor: true } };
	const mod = bootBundle();
	for (let i = 0; i < 8; i++) await tick();
	assert.deepStrictEqual(posts, ["/api/method/passkeys.passkey.begin_login"]);
	assert.strictEqual(global.document.documentElement.getAttribute("data-passkeys-second-factor-ready"), "true");
	assert.strictEqual(submitListeners.length, 1);
	assert.strictEqual(mod.state.sfInterceptor, submitListeners[0].fn);
});

test("flags that say passkeys are off remove the bundle without asking begin_login", async () => {
	posts.length = 0;
	submitListeners.length = 0;
	global.document.documentElement.removeAttribute("data-passkeys-second-factor-ready");
	window.frappe.boot = { passkeys_login: { enabled: false, modes: { first_factor: false, second_factor: true } } };
	const mod = bootBundle();
	for (let i = 0; i < 8; i++) await tick();
	assert.deepStrictEqual(posts, []);
	assert.strictEqual(submitListeners.length, 0);
	assert.strictEqual(mod.state.sfInterceptor, null);
});
