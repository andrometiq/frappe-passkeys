// passkey_setup.test.js — the one-time setup link page: the token leaves the address bar, opening
// the page never verifies, and a refusal keeps the button usable.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const BUNDLE = "../../public/js/passkey_setup.bundle.js";
const BEGIN = "passkeys.api.setup_link.begin_setup";
const VERIFY = "passkeys.api.setup_link.verify_setup";

// Loads the page with `replies` (method -> response) and returns its nodes and what was sent.
async function openPage(replies, createCredential) {
	const nodes = {};
	const element = (id) => (nodes[id] = nodes[id] || {
		id, hidden: true, disabled: false, textContent: "",
		setAttribute() {}, addEventListener(type, fn) { this["on" + type] = fn; },
	});
	const sent = [], replaced = [];
	global.document = { getElementById: element };
	global.window = {
		location: { hash: "#tok-1", pathname: "/passkey-setup" },
		history: { replaceState: (state, title, url) => replaced.push(url) },
		frappe: { passkeys_common: {
			t: (text, args) => text.replace("{0}", args ? args[0] : "{0}"),
			post: (method, body) => { sent.push([method, body]); return Promise.resolve(replies[method]); },
			unwrapMessage: (body) => body.message,
			serverMessages: (body) => body.text || null,
			loadAppTranslations: () => Promise.resolve(),
			createCredential: createCredential || (() => Promise.resolve({ id: "new" })),
		} },
	};
	delete require.cache[require.resolve(BUNDLE)];
	const page = require(BUNDLE);
	await page.ready;
	return { page, sent, replaced, node: (name) => nodes["passkey-setup-" + name] };
}

const begun = { ok: true, body: { message: { state_id: "s1", options: { user: { name: "alice@example.com" } } } } };

test("opening shows the account, hides the token and adds nothing", async () => {
	const { sent, replaced, node } = await openPage({ [BEGIN]: begun });
	assert.deepEqual(sent, [[BEGIN, { token: "tok-1" }]]);
	assert.deepEqual(replaced, ["/passkey-setup"]);
	assert.match(node("text").textContent, /alice@example\.com/);
	assert.equal(node("add").hidden, false);
});

test("the button adds the passkey and then offers only the sign-in", async () => {
	const { page, sent, node } = await openPage({ [BEGIN]: begun, [VERIFY]: { ok: true, body: { message: {} } } });
	await page.add();
	assert.deepEqual(sent.at(-1), [VERIFY, { token: "tok-1", state_id: "s1", credential: '{"id":"new"}' }]);
	assert.equal(node("add").hidden, true);
	assert.equal(node("login").hidden, false);
});

test("a dead link shows the server's words and no button", async () => {
	const { node } = await openPage({ [BEGIN]: { ok: false, body: { text: "This link was already used." } } });
	assert.equal(node("status").textContent, "This link was already used.");
	assert.equal(node("add").hidden, true);
});

test("a closed device prompt keeps the button for another try", async () => {
	const closed = Object.assign(new Error("x"), { name: "NotAllowedError" });
	const { page, sent, node } = await openPage({ [BEGIN]: begun }, () => Promise.reject(closed));
	await page.add();
	assert.equal(node("status").textContent, "Passkey creation was cancelled.");
	assert.equal(node("add").disabled, false);
	assert.ok(!sent.some(([method]) => method === VERIFY));
});
