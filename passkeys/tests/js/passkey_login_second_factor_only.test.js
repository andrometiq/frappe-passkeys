// passkey_login_second_factor_only.test.js — /login with only the second factor on.
//
// The page's flags say first_factor is off, so boot() installs the second-factor interceptor
// and never posts begin_login: no rate-limited guest call on every /login view. Own process
// (node:test), so the bundle's BOOTED latch is fresh.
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
	querySelector(selector) { return selector === ".page-card-actions" ? fakeEl() : null; },
	querySelectorAll() { return []; },
	addEventListener(type, fn, capture) { if (type === "submit") submitListeners.push({ fn, capture }); },
	removeEventListener() {},
};
global.document.body = fakeEl();
global.document.documentElement = Object.assign(fakeEl(), { lang: "en" });

const posts = [];
global.fetch = function (url) {
	posts.push(url);
	return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: {} }) });
};
// A browser that could run a first-factor ceremony: only the page's flags keep begin_login out.
global.window = {
	frappe: {
		passkeys_common: C,
		boot: { passkeys_login: { enabled: true, modes: { first_factor: false, second_factor: true } } },
	},
	login: { login_handlers: {} },
	addEventListener() {},
	PublicKeyCredential: { getClientCapabilities: () => Promise.resolve({ conditionalGet: true }) },
};

const mod = require("../../public/js/passkey_login.bundle.js");

test("second factor only: the interceptor is installed and begin_login is never posted", async () => {
	window.frappe._passkey_login.boot();
	for (let i = 0; i < 8; i++) await tick();
	assert.deepStrictEqual(posts, [], "no guest call on a second-factor-only /login");
	const root = global.document.documentElement;
	assert.strictEqual(root.getAttribute("data-passkeys-second-factor-ready"), "true");
	assert.strictEqual(submitListeners.length, 1);
	assert.strictEqual(submitListeners[0].capture, true);
	assert.strictEqual(mod.state.sfInterceptor, submitListeners[0].fn);
});
