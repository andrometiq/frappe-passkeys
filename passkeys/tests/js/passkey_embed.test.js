// passkey_embed.test.js — the one line for other pages: the loader loads what the server names, in
// order and once, and never breaks the page; the button signs in and says why it couldn't.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const LOADER = "../../public/js/passkey_embed.js";
const BUNDLE = "../../public/js/passkey_embed.bundle.js";

function node(tag) {
	const listeners = {}, attributes = {};
	return {
		tag, children: [], textContent: "", hidden: false, disabled: false,
		get firstChild() { return this.children[0] || null; },
		appendChild(child) { this.children.push(child); return child; },
		setAttribute(name, value) { attributes[name] = value; },
		getAttribute(name) { return name in attributes ? attributes[name] : null; },
		addEventListener(type, fn) { listeners[type] = fn; },
		dispatchEvent(event) { return listeners[event.type] ? listeners[event.type](event) !== false : true; },
		click() { return listeners.click(); },
	};
}

async function runLoader({ fetch, frappe = {} }) {
	const head = node("head");
	global.fetch = fetch;
	global.window = { frappe };
	global.document = {
		readyState: "complete", head,
		createElement: node,
		querySelector: (selector) => head.children.find((child) => selector.includes('"' + (child.src || child.href) + '"')),
	};
	delete require.cache[require.resolve(LOADER)];
	require(LOADER);
	await window.frappe.passkeys_embed.check();
	return head.children;
}

const reply = (message) => () => Promise.resolve({ ok: true, json: () => Promise.resolve({ message }) });

test("the loader loads what the server names, in order, once", async () => {
	const boot = { passkeys: { enabled: true }, csrf_token: "t" };
	const loaded = await runLoader({ fetch: reply({ js: ["/a.js", "/b.js"], css: ["/c.css"], boot }), frappe: { boot: { lang: "en" } } });
	assert.deepEqual(loaded.map((child) => child.src || child.href), ["/c.css", "/a.js", "/b.js"]);
	assert.ok(loaded.slice(1).every((script) => script.async === false));
	assert.deepEqual(window.frappe.boot, { lang: "en", ...boot });
});

test("the loader leaves a page Frappe rendered alone", async () => {
	let asked = 0;
	const loaded = await runLoader({ fetch: () => { asked += 1; return reply({})(); }, frappe: { boot: { passkeys: {} } } });
	assert.equal(asked, 0);
	assert.equal(loaded.length, 0);
});

test("without the app or the network the page works as before", async () => {
	assert.equal((await runLoader({ fetch: () => Promise.resolve({ ok: false }) })).length, 0);
	assert.equal((await runLoader({ fetch: () => Promise.reject(new Error("offline")) })).length, 0);
});

function openBundle(result) {
	const went = [];
	global.HTMLElement = function () {};
	global.CustomEvent = function (type) { this.type = type; };
	global.document = { createElement: node };
	global.window = {
		customElements: { get: () => null, define() {} },
		location: { pathname: "/shop", assign: (url) => went.push(url), reload: () => went.push("reload") },
		frappe: {
			passkeys_common: { t: (text) => text },
			passkeys: { headless: { login: () => Promise.resolve(result) } },
		},
	};
	delete require.cache[require.resolve(BUNDLE)];
	const element = node("passkey-login");
	return { bundle: require(BUNDLE), element, went };
}

test("the button takes the page's label and class, and goes to redirect", async () => {
	const { bundle, element, went } = openBundle({ ok: true, redirect: "/app" });
	element.setAttribute("label", "Passkey");
	element.setAttribute("button-class", "shop-button");
	element.setAttribute("redirect", "/shop/home");
	bundle.render(element);
	const [button] = element.children;
	assert.equal(button.textContent, "Passkey");
	assert.equal(button.className, "shop-button");
	await button.click();
	await Promise.resolve();
	assert.deepEqual(went, ["/shop/home"]);
});

test("without redirect the page reloads, unless it takes over", async () => {
	const { bundle, element, went } = openBundle({ ok: true });
	const [button, status] = [node("button"), node("p")];
	await bundle.signIn(element, button, status);
	assert.deepEqual(went, ["reload"]);
	element.addEventListener("passkey:signed-in", () => false); // preventDefault()
	await bundle.signIn(element, button, status);
	assert.deepEqual(went, ["reload"]);
});

test("a closed prompt is silent; a refusal says one general sentence", async () => {
	for (const [result, words] of [
		[{ ok: false, reason: "gesture", code: "user_cancelled" }, /^$/],
		[{ ok: false, reason: "network" }, /reach the server/],
		[{ ok: false, reason: "server", kind: "unknown_credential" }, /isn't known here/],
		[{ ok: false, reason: "server", kind: "uv_setup_required" }, /one more step/],
	]) {
		const { bundle, element, went } = openBundle(result);
		const [button, status] = [node("button"), node("p")];
		await bundle.signIn(element, button, status);
		assert.match(status.textContent, words);
		assert.equal(button.disabled, false);
		assert.deepEqual(went, []);
	}
});
