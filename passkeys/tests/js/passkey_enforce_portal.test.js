// passkey_enforce_portal.test.js — the portal enforcement interstitial's DEFER-on-Esc
// contract (grace-evasion fix, portal twin of passkey_enforce_desk.test.js).
//
// The portal builds its own modal (no frappe.ui.Dialog). A non-blocking enforce gate
// honors Esc (the engine calls close() when !cfg.static); before the fix showEnforceModal
// passed no onClose, so an Esc dismissal closed the gate without spending grace. The fix
// passes an onClose that records a DEFER once (guarded by `_settled`), mirroring the
// confirm modal.
//
// No bench / no jsdom — a hand-rolled document whose keydown listeners can be dispatched
// (to simulate Esc) + a fetch probe, loaded through the portal bundle's node seam.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const C = require("../../public/js/passkey_common.bundle.js");
const M = require("../../public/js/passkey_manage_common.bundle.js");

// Node 21+ ships a getter-only global `navigator`; define it instead of assigning.
function installNavigator(value) {
	Object.defineProperty(globalThis, "navigator", { configurable: true, enumerable: true, value, writable: true });
}

// Swallow the focus setTimeout buildModal.open() schedules.
global.setTimeout = function () { return 0; };
global.clearTimeout = function () {};

// ------------------------------------------------------------- minimal DOM (no jsdom)
function fakeEl(tag) {
	const node = {
		tagName: String(tag || "").toUpperCase(),
		id: "", className: "", textContent: "", innerHTML: "", type: "",
		_attrs: {}, _listeners: {}, children: [], parentNode: null,
		setAttribute(k, v) { node._attrs[k] = v; },
		getAttribute(k) { return node._attrs[k]; },
		appendChild(c) { c.parentNode = node; node.children.push(c); return c; },
		insertBefore(c, before) { c.parentNode = node; const i = node.children.indexOf(before); node.children.splice(i < 0 ? 0 : i, 0, c); return c; },
		remove() { if (node.parentNode) node.parentNode.removeChild(node); },
		removeChild(c) { const i = node.children.indexOf(c); if (i >= 0) node.children.splice(i, 1); c.parentNode = null; return c; },
		addEventListener(type, fn) { (node._listeners[type] = node._listeners[type] || []).push(fn); },
		removeEventListener(type, fn) { const a = node._listeners[type]; if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
		dispatch(type, ev) { (node._listeners[type] || []).slice().forEach((fn) => fn(ev || {})); },
		click() { node.dispatch("click", {}); },
		classList: {
			contains(c) { return node.className.split(" ").includes(c); },
			add(c) { node.className += " " + c; },
			remove(c) { node.className = node.className.split(" ").filter((name) => name !== c).join(" "); },
		},
		focus() {},
		querySelector() { return null; },
		querySelectorAll(selector) {
			if (selector !== "button") return [];
			const found = [];
			(function walk(n) { n.children.forEach((c) => { if (c.tagName === "BUTTON") found.push(c); walk(c); }); })(node);
			return found;
		},
	};
	return node;
}
function findButton(root, pred) {
	if (!root) return null;
	if (root.tagName === "BUTTON" && pred(root)) return root;
	for (const c of root.children) { const f = findButton(c, pred); if (f) return f; }
	return null;
}
function findNode(root, pred) {
	if (!root) return null;
	if (pred(root)) return root;
	for (const c of root.children) { const f = findNode(c, pred); if (f) return f; }
	return null;
}
function findLastNode(root, pred) {
	if (!root) return null;
	for (let i = root.children.length - 1; i >= 0; i -= 1) {
		const f = findLastNode(root.children[i], pred);
		if (f) return f;
	}
	return pred(root) ? root : null;
}
function makeDoc() {
	const keydown = [];
	const doc = {
		activeElement: null,
		createElement: (tag) => fakeEl(tag),
		getElementById: () => null,
		querySelector: () => null,
		addEventListener(type, fn) { if (type === "keydown") keydown.push(fn); },
		removeEventListener(type, fn) { if (type === "keydown") { const i = keydown.indexOf(fn); if (i >= 0) keydown.splice(i, 1); } },
		_keydown(ev) { keydown.slice().forEach((fn) => fn(ev)); },
	};
	doc.body = fakeEl("body");
	doc.documentElement = doc.body;
	return doc;
}
function pressEscape() { global.document._keydown({ key: "Escape", preventDefault() {} }); }

// ------------------------------------------------------------ record-enforcement probe
const fetchLog = [];
global.fetch = function (url, opts) {
	let body = {};
	try { body = JSON.parse((opts && opts.body) || "{}"); } catch (e) { /* ignore */ }
	fetchLog.push({ url: String(url), method: opts && opts.method, body });
	return Promise.resolve({ ok: true, status: 200, json() { return Promise.resolve({ message: {} }); } });
};
function deferCount() {
	return fetchLog.filter((f) => f.url.includes("record_enforcement") && f.body.event === M.ENFORCE_EVENTS.DEFER).length;
}

const frappeObj = { passkeys_common: C, passkeys_manage_common: M };
global.frappe = frappeObj;
global.window = { frappe: frappeObj };
global.document = makeDoc(); // require-time document (mountRoot probe → null)

const mod = require("../../public/js/passkey_portal.bundle.js");
assert.strictEqual(typeof mod.showEnforceModal, "function", "node test seam must export showEnforceModal");
assert.strictEqual(typeof mod.makeConfirmUI, "function", "node test seam must export makeConfirmUI");

test("portal pages publish the documented frappe.ui.passkey.confirm and .call", () => {
	assert.strictEqual(typeof frappeObj.passkeys.confirm, "function");
	assert.strictEqual(frappeObj.ui.passkey.confirm, frappeObj.passkeys.confirm);
	assert.strictEqual(frappeObj.ui.passkey.call, frappeObj.passkeys.call);
});

test("portal enforce: Esc on a non-blocking gate records exactly one defer", () => {
	fetchLog.length = 0;
	global.document = makeDoc(); // the bundle reads `document` as a bare global at call time
	mod.showEnforceModal({}, { blocking: false, graceRemaining: 2 });
	assert.strictEqual(deferCount(), 0, "opening the gate records nothing");

	pressEscape();
	assert.strictEqual(deferCount(), 1, "an Esc dismissal spends exactly one grace login");

	pressEscape(); // listener removed on close + _settled guard — no double
	assert.strictEqual(deferCount(), 1, "a repeated Esc does not double-record");
});

test("portal enforce: the explicit 'Remind me later' records ONE defer and its follow-on close adds none", () => {
	fetchLog.length = 0;
	global.document = makeDoc();
	mod.showEnforceModal({}, { blocking: false, graceRemaining: 3 });
	const overlay = global.document.body.children[global.document.body.children.length - 1];
	const later = findButton(overlay, (b) => (b.className || "").includes("btn-default"));
	assert.ok(later, "the 'Remind me later' button is present while grace remains");

	later.click(); // records DEFER, sets _settled, closes — onClose must see _settled and no-op
	assert.strictEqual(deferCount(), 1, "exactly one defer from the explicit action (onClose does not double it)");
});

test("portal enforce: a blocking (static) gate cannot be Esc-dismissed and records no defer", () => {
	fetchLog.length = 0;
	global.document = makeDoc();
	mod.showEnforceModal({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	pressEscape();
	assert.strictEqual(deferCount(), 0, "a static blocking gate suppresses Esc and records no defer");
});

test("portal enforce: the blocking gate's escape is labelled by what it does under each policy", () => {
	const labels = [M.COPY.enforceCantSetUp, M.COPY.enforceContactAdmin];
	const incapable = () => fetchLog.filter((f) => f.body.event === M.ENFORCE_EVENTS.INCAPABLE).length;
	fetchLog.length = 0;

	global.document = makeDoc();
	mod.showEnforceModal({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const cantSetUp = findButton(global.document.body, (b) => labels.includes(b.textContent));
	assert.strictEqual(cantSetUp.textContent, M.COPY.enforceCantSetUp, "Degrade notifies nobody, so it must not promise an admin");
	cantSetUp.click();
	assert.strictEqual(global.document.body.children.length, 0, "under Degrade the escape lets the user through");
	assert.strictEqual(incapable(), 1, "the incapable claim is still recorded");

	global.document = makeDoc();
	mod.showEnforceModal({ enforcement: { incapable_policy: "block_notify" } }, { blocking: true, graceRemaining: 0 });
	const contact = findButton(global.document.body, (b) => labels.includes(b.textContent));
	assert.strictEqual(contact.textContent, M.COPY.enforceContactAdmin);
	contact.click();
	assert.strictEqual(global.document.body.children.length, 1, "Block + Notify Admin keeps the gate up");
	assert.ok(findNode(global.document.body, (n) => n.textContent === "We've recorded that you can't set up a passkey on this device. Ask your administrator what to do next, or try again on a device with a fingerprint, face or screen lock."),
		"the notice claims no delivery and says what to do next");
	assert.ok(findNode(global.document.body, (n) => n.tagName === "H4" && n.textContent === "Ask your administrator for help"));
	assert.ok(findButton(global.document.body, (b) => b.textContent === "Try again"));
});

test("portal enforce: Sign out posts to logout, then opens the login page", async () => {
	const signOut = (policy) => {
		global.window.location = { href: "/me" };
		global.document = makeDoc();
		mod.showEnforceModal({ enforcement: { incapable_policy: policy } }, { blocking: true, graceRemaining: 0 });
		if (policy === "block_notify") findButton(global.document.body, (b) => b.textContent === M.COPY.enforceContactAdmin).click();
		findButton(global.document.body, (b) => b.textContent === M.COPY.enforceSignOut).click();
		return tick();
	};
	for (const policy of ["degrade", "block_notify"]) {
		fetchLog.length = 0;
		await signOut(policy);
		const logouts = fetchLog.filter((f) => f.url.includes("logout")).map((f) => ({ url: f.url, method: f.method }));
		assert.deepStrictEqual(logouts, [{ url: "/api/method/logout", method: "POST" }], policy);
		assert.strictEqual(global.window.location.href, "/login", policy);
	}
	const probe = global.fetch;
	global.fetch = () => Promise.resolve({ ok: false, status: 403, json() { return Promise.resolve({}); } });
	try {
		await signOut("degrade");
		assert.strictEqual(global.window.location.href, "/me", "a refused sign-out leaves the gate up");
	} finally {
		global.fetch = probe;
		delete global.window.location;
	}
});

test("portal enforce: the required prompt's body says whether it can still be put off", () => {
	const body = (blocking) => {
		global.document = makeDoc();
		mod.showEnforceModal({ enforcement: { incapable_policy: "degrade" } }, { blocking, graceRemaining: 2 });
		return global.document.body;
	};
	const open = body(false);
	assert.ok(findNode(open, (n) => n.tagName === "H4" && n.textContent === "Add a passkey to your account"));
	assert.ok(findNode(open, (n) => /Once your skips run out, this request can't be put off\.$/.test(n.textContent)));
	assert.ok(findButton(open, (b) => b.textContent === "Remind me later (skips left: 2)"));
	assert.ok(findNode(body(true), (n) => /^Your organization requires a passkey, and this request can't be put off\./.test(n.textContent)));
});

// The gate's CTA with frappe.passkeys.headless.register stubbed to settle as `outcome` does.
function clickGateAdd(outcome) {
	global.document = makeDoc();
	installNavigator({ credentials: { create() {} } });
	frappeObj.passkeys.headless = { register: outcome };
	mod.showEnforceModal({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const overlay = global.document.body.children[0];
	findButton(overlay, (b) => b.textContent === M.COPY.nudgeCta).click();
	return { overlay, line: () => findNode(overlay, (n) => (n.className || "").split(" ").includes("passkey-portal-status")) };
}

test("the enforcement gate shows its own progress and errors, and stays open", async () => {
	let fail;
	const gate = clickGateAdd(() => new Promise((resolve, reject) => { fail = reject; }));
	try {
		assert.strictEqual(gate.line().textContent, "Follow your device's prompt to add a passkey…", "progress shows inside the gate");
		assert.strictEqual(gate.line().getAttribute("role"), "status");
		fail(Object.assign(new Error("add_failed"), { code: "add_failed", message: M.COPY.addFailed }));
		await tick();
		assert.strictEqual(gate.line().textContent, M.COPY.addFailed, "the failure shows inside the gate");
		assert.strictEqual(gate.line().getAttribute("role"), "alert");
		assert.strictEqual(gate.overlay.parentNode, global.document.body, "the gate stays open");
	} finally { delete frappeObj.passkeys.headless; }
});

test("portal add: a closed device prompt is not reported as a failure; other failures show their reason", async () => {
	const rejection = (code, message) => () => Promise.reject(Object.assign(new Error(code), { code, message }));
	try {
		const cancelled = clickGateAdd(rejection("user_cancelled", "Passkey creation was cancelled."));
		await tick();
		assert.strictEqual(cancelled.line().textContent, "No passkey was added — the prompt was closed.", "a closed prompt says so, not as a failure");
		assert.strictEqual(cancelled.line().getAttribute("role"), "status");
		assert.strictEqual(cancelled.overlay.parentNode, global.document.body, "the gate stays open");
		const expired = clickGateAdd(rejection("add_expired", C.CEREMONY_EXPIRED_MESSAGE));
		await tick();
		assert.strictEqual(expired.line().textContent, C.CEREMONY_EXPIRED_MESSAGE, "the reason, not a generic failure");
		assert.strictEqual(expired.line().getAttribute("role"), "alert");
	} finally { delete frappeObj.passkeys.headless; }
});

test("portal confirm: the lead is a sentence whatever the action's label", async () => {
	global.document = makeDoc();
	const lead = () => findNode(global.document.body, (n) => n.className === "passkey-confirm-lead").textContent;
	const ui = mod.makeConfirmUI();
	const choice = ui.chooseMethod({ action: "myapp.release_payment", actionLabel: "Release payment", canPassword: true });
	assert.strictEqual(lead(), "Use your passkey to confirm this.");
	choice.catch(() => {});
	pressEscape();
	const password = ui.collectPassword({ action: "myapp.release_payment", actionLabel: "Release payment" });
	assert.strictEqual(lead(), "Enter your password to confirm this.");
	pressEscape();
	await assert.rejects(password, (err) => err.code === C.CONFIRM_CODES.USER_CANCELLED);
});

test("portal confirm: the passkey prompt's progress shows inside the dialog, not in the page's live region outside it", async () => {
	global.document = bannerDoc();
	C.announce(global.document, "That password wasn't right. Try again.");
	const region = () => findNode(global.document.body, (n) => n.id === C.LIVE_REGION_ID);
	const ui = mod.makeConfirmUI();
	const choice = ui.chooseMethod({ action: "myapp.pay", actionLabel: "Pay invoice" });
	const box = findNode(global.document.body, (n) => n.className === "passkey-confirm-msg");
	assert.strictEqual(box.getAttribute("aria-live"), "polite");
	ui.announce("Waiting for your passkey…");
	assert.strictEqual(box.textContent, "Waiting for your passkey…");
	assert.strictEqual(region().textContent, "That password wasn't right. Try again.", "nothing goes to the region the aria-modal dialog hides");
	choice.catch(() => {});
	ui.done();
	assert.strictEqual(region().textContent, "", "done leaves nothing stale on the page");
});

test("portal confirm: the passkey-management confirm names the change in plain words", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const choice = ui.chooseMethod({ action: "passkeys.manage", canPassword: true });
	assert.ok(findNode(global.document.body, (n) => n.tagName === "STRONG" && n.textContent === "Change your passkeys"));
	assert.strictEqual(findNode(global.document.body, (n) => n.className === "passkey-confirm-lead").textContent,
		"To keep your account safe, confirm it's you before changing your passkeys.");
	choice.catch(() => {});
	pressEscape();
});

test("portal confirm: direct password route opens and Esc rejects instead of hanging", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const pending = ui.collectPassword({ action: "myapp.pay", actionLabel: "Pay invoice" });
	assert.strictEqual(global.document.body.children.length, 1, "password-only route must open its modal");
	const overlay = global.document.body.children[0];
	assert.ok(findNode(overlay, (n) => n.id === "passkey-portal-pw"), "password input is visible");
	pressEscape();
	await assert.rejects(pending, (err) => err.code === C.CONFIRM_CODES.USER_CANCELLED);
});

test("portal confirm: password error remains visible on the retry prompt, spoken once by its own alert", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const first = ui.collectPassword({ action: "myapp.pay", actionLabel: "Pay invoice" });
	let overlay = global.document.body.children[0];
	const input = findNode(overlay, (n) => n.id === "passkey-portal-pw");
	input.value = "wrong";
	findButton(overlay, (b) => (b.className || "").includes("btn-primary")).click();
	assert.strictEqual(await first, "wrong");

	ui.passwordError("That password wasn't right. Try again.");
	const retry = ui.collectPassword({ action: "myapp.pay", actionLabel: "Pay invoice" });
	overlay = global.document.body.children[0];
	const error = findLastNode(overlay, (n) => (n.className || "").includes("passkey-confirm-msg"));
	assert.strictEqual(error.textContent, "That password wasn't right. Try again.");
	assert.strictEqual(error.getAttribute("role"), "alert");
	assert.strictEqual(findNode(global.document.body, (n) => n.id === C.LIVE_REGION_ID), null,
		"spoken once, by the dialog's own alert: not copied to the page's live region");
	pressEscape();
	await assert.rejects(retry, (err) => err.code === C.CONFIRM_CODES.USER_CANCELLED);
});

test("portal confirm: a wrong password marks the message and the field as an error; progress text does not", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const context = { action: "myapp.pay", actionLabel: "Pay invoice" };
	// The fake keeps a re-rendered prompt's old nodes: act on the newest.
	const primary = (overlay) => findLastNode(overlay, (n) => n.tagName === "BUTTON" && (n.className || "").includes("btn-primary"));
	const first = ui.collectPassword(context);
	let overlay = global.document.body.children[0];
	assert.strictEqual(findNode(overlay, (n) => n.id === "passkey-portal-pw").getAttribute("aria-invalid"), "false");
	primary(overlay).click();
	await first;

	ui.passwordError("That password wasn't right. Try again.");
	const retry = ui.collectPassword(context);
	overlay = global.document.body.children[0];
	const input = findLastNode(overlay, (n) => n.id === "passkey-portal-pw"); // the re-rendered prompt's
	const box = findLastNode(overlay, (n) => (n.className || "").includes("passkey-confirm-msg"));
	assert.ok(box.classList.contains("passkey-confirm-msg--error"), "the message reads as an error");
	assert.strictEqual(input.getAttribute("aria-invalid"), "true", "the field is marked invalid");
	input.value = "right";
	primary(overlay).click();
	assert.strictEqual(await retry, "right");
	assert.strictEqual(input.getAttribute("aria-invalid"), "false", "a submit clears the mark");
	// The engine says nothing between the submit and the answer: no red message lingers meanwhile.
	assert.strictEqual(box.textContent, "", "a submit clears the message");
	assert.ok(!box.classList.contains("passkey-confirm-msg--error"), "and its error look");
	ui.announce("Confirming it's you…");
	assert.ok(!box.classList.contains("passkey-confirm-msg--error"), "progress text is not an error");
	pressEscape();
});

test("portal confirm: Esc or Cancel after the pick reports the cancel to the engine; done()'s own close does not", async () => {
	let cancels = 0;
	const choice = { action: "myapp.pay", actionLabel: "Pay invoice", canPasskey: true, canPassword: true, cancel: () => { cancels += 1; } };
	const primary = (b) => (b.className || "").includes("btn-primary");
	for (const close of [pressEscape, () => findButton(global.document.body, (b) => b.textContent === "Cancel").click()]) {
		global.document = makeDoc();
		const ui = mod.makeConfirmUI();
		const picked = ui.chooseMethod(choice);
		findButton(global.document.body, primary).click();
		assert.strictEqual(await picked, "passkey");
		const before = cancels;
		close();
		assert.strictEqual(global.document.body.children.length, 0, "the dialog closed");
		assert.strictEqual(cancels, before + 1, "the close after the pick reached the engine");
	}

	global.document = makeDoc();
	const finished = mod.makeConfirmUI();
	finished.chooseMethod(choice);
	const before = cancels;
	finished.done(true);
	assert.strictEqual(global.document.body.children.length, 0);
	assert.strictEqual(cancels, before, "the engine's own close is not a cancel");
});

test("portal confirm: Esc while a password-only check runs reports the cancel to the engine", async () => {
	let cancels = 0;
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const typed = ui.collectPassword({ action: "myapp.pay", actionLabel: "Pay invoice", cancel: () => { cancels += 1; } });
	const overlay = global.document.body.children[0];
	findNode(overlay, (n) => n.id === "passkey-portal-pw").value = "secret";
	findButton(overlay, (b) => (b.className || "").includes("btn-primary")).click();
	assert.strictEqual(await typed, "secret");
	pressEscape();
	assert.strictEqual(global.document.body.children.length, 0, "the dialog closed");
	assert.strictEqual(cancels, 1, "the close reached the engine");
});

const tick = () => new Promise((resolve) => setImmediate(resolve));
const normalFetch = global.fetch;
function bannerDoc() {
	const doc = makeDoc();
	doc.querySelector = (selector) => selector.includes("update-password") ? null : doc.body; // not /me
	doc.getElementById = (id) => findNode(doc.body, (n) => n.id === id);
	return doc;
}

test("portal nudge: SHOWN follows insertion and no host spends nothing", () => {
	fetchLog.length = 0;
	global.document = bannerDoc();
	global.fetch = (url, opts) => {
		assert.ok(document.getElementById("passkey-portal-nudge"));
		return normalFetch(url, opts);
	};
	try {
		mod.renderNudgeBanner();
		assert.strictEqual(fetchLog.length, 1);
		assert.strictEqual(fetchLog[0].body.event, M.NUDGE_EVENTS.SHOWN);
		global.document = makeDoc();
		mod.renderNudgeBanner();
		assert.strictEqual(fetchLog.length, 1);
	} finally { global.fetch = normalFetch; }
});

test("portal: disabled modes suppress nudge and enforcement", async () => {
	global.document = bannerDoc();
	fetchLog.length = 0;
	frappeObj.boot = { passkeys: { enabled: false, nudge_state: { eligible: true },
		enforcement: { effective: "enforce", in_scope: true, degrade_nudge_eligible: true } } };
	mod.maybeEnforceOrNudge();
	await tick();
	assert.strictEqual(document.body.children.length, 0);
	assert.strictEqual(fetchLog.length, 0);
	delete frappeObj.boot;
});

test("portal: Degrade renders directly using enforcement cadence", async () => {
	for (const eligible of [true, false, undefined]) {
		global.document = bannerDoc();
		fetchLog.length = 0;
		frappeObj.boot = { passkeys: { enabled: true, credential_count: 0, nudge_state: { eligible: false },
			enforcement: { effective: "enforce", in_scope: true, incapable_policy: "degrade", degrade_nudge_eligible: eligible } } };
		mod.maybeEnforceOrNudge();
		await tick();
		assert.strictEqual(!!document.getElementById("passkey-portal-nudge"), eligible === true);
		assert.strictEqual(fetchLog.length, eligible === true ? 1 : 0);
	}
	delete frappeObj.boot;
});

function nudgeError() {
	return findNode(document.body, (n) => (n.className || "").includes("passkey-nudge-error"));
}

test("portal opt-out keeps the banner until saved; a failure shows a visible alert and stays retryable", async () => {
	frappeObj.show_alert = () => {};
	try {
		for (const outcome of [true, false, "reject"]) {
			global.document = bannerDoc();
			let settle;
			global.fetch = () => new Promise((resolve, reject) => {
				settle = () => outcome === "reject" ? reject(new Error("offline")) :
					resolve({ ok: outcome, json: () => Promise.resolve({}) });
			});
			mod.renderNudgeBanner();
			settle(); // SHOWN
			const never = findButton(document.body, (b) => b.textContent === M.COPY.nudgeNever);
			never.click();
			never.click(); // a double click while saving sends nothing more
			assert.ok(document.getElementById("passkey-portal-nudge"), "banner stays while the opt-out is in flight");
			settle();
			await tick();
			if (outcome === true) {
				assert.strictEqual(document.getElementById("passkey-portal-nudge"), null, outcome);
				continue;
			}
			assert.ok(document.getElementById("passkey-portal-nudge"), "banner stays after a failed opt-out");
			assert.strictEqual(nudgeError().getAttribute("role"), "alert");
			assert.strictEqual(nudgeError().textContent, M.COPY.nudgeSaveFailed);
			global.fetch = () => Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
			never.click(); // retry succeeds
			await tick();
			assert.strictEqual(document.getElementById("passkey-portal-nudge"), null, "retry removes the banner");
		}
	} finally { global.fetch = normalFetch; delete frappeObj.show_alert; }
});

test("Not now or Don't ask again on the portal reminder says where to add a passkey later", async () => {
	const alerts = [];
	frappeObj.show_alert = (opts) => alerts.push(opts);
	const where = { message: "You can add a passkey any time in My Account, under Passkeys.", indicator: "blue" };
	try {
		for (const label of [M.COPY.nudgeLater, M.COPY.nudgeNever]) {
			global.document = bannerDoc();
			global.fetch = () => Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
			alerts.length = 0;
			mod.renderNudgeBanner();
			findButton(document.body, (b) => b.textContent === label).click();
			await tick();
			assert.strictEqual(document.getElementById("passkey-portal-nudge"), null, label);
			assert.deepStrictEqual(alerts, [where], label);
		}
	} finally { global.fetch = normalFetch; delete frappeObj.show_alert; }
});

const detectCapabilities = C.detectCapabilities;
function bootPortal(passkeys) {
	frappeObj.boot = { passkeys };
	C.detectCapabilities = () => Promise.resolve({ supported: true, uvpaa: true });
	delete require.cache[require.resolve("../../public/js/passkey_portal.bundle.js")];
	return require("../../public/js/passkey_portal.bundle.js");
}

test("portal /passkeys page shows no nudge banner (its own render would wipe a counted banner)", async () => {
	global.document = bannerDoc();
	const root = fakeEl("div");
	root.id = "passkey-portal-root";
	document.body.appendChild(root);
	fetchLog.length = 0;
	try {
		bootPortal({ enabled: true, credential_count: 0, nudge_state: { eligible: true } });
		await tick();
		assert.strictEqual(document.getElementById("passkey-portal-nudge"), null);
		assert.strictEqual(fetchLog.filter((f) => f.url.includes("record_nudge")).length, 0, "nothing counted");
	} finally { C.detectCapabilities = detectCapabilities; delete frappeObj.boot; }
});

test("portal boot merges the app catalog before its first paint", async () => {
	global.document = bannerDoc();
	window.__ = (str) => (frappeObj._messages && frappeObj._messages[str]) || str;
	global.fetch = (url, opts) => url.includes("get_app_translations")
		? Promise.resolve({ ok: true, json: () => Promise.resolve({ message: { [M.COPY.nudgeTitle]: "Connexion plus rapide" } }) })
		: normalFetch(url, opts);
	try {
		bootPortal({ enabled: true, credential_count: 0, nudge_state: { eligible: true } });
		await tick();
		const title = findNode(document.body, (n) => n.tagName === "STRONG");
		assert.ok((document.getElementById("passkey-portal-nudge").className || "").includes("alert-info"));
		assert.strictEqual(title.textContent, "Connexion plus rapide");
	} finally {
		global.fetch = normalFetch; C.detectCapabilities = detectCapabilities;
		delete frappeObj.boot; delete frappeObj._messages; delete window.__;
	}
});

// ------------------------------------------------------------ impersonation
// A session impersonating the user meets no gate or banner, records nothing
// against the user, and sees the /passkeys cards read-only.

test("portal impersonation: a blocking verdict shows no gate or banner and records nothing", async () => {
	for (const impersonated of [false, true]) {
		global.document = bannerDoc();
		fetchLog.length = 0;
		frappeObj.boot = { passkeys: { enabled: true, impersonated, credential_count: 0, nudge_state: { eligible: true },
			enforcement: { effective: "enforce", in_scope: true, blocking: true, grace_remaining: 0, incapable_policy: "block_notify" } } };
		mod.maybeEnforceOrNudge();
		await tick();
		if (!impersonated) {
			assert.ok(document.body.children.length > 0, "control: the user meets the blocking gate");
			continue;
		}
		assert.strictEqual(document.body.children.length, 0);
		assert.strictEqual(fetchLog.length, 0);
	}
	delete frappeObj.boot;
});

test("portal impersonation: the /passkeys cards are read-only", async () => {
	global.fetch = (url, opts) => {
		if (!String(url).includes("list_credentials")) return normalFetch(url, opts);
		const message = { site_rp_id: "example.com", credentials: [{ name: "WC-1", label: "Phone", enabled: 1, stale: false, usable: true }], passkey_only_login: 0 };
		return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message }) });
	};
	const byClass = (root, cls) => findNode(root, (n) => (n.className || "").split(" ").includes(cls));
	try {
		for (const impersonated of [false, true]) {
			global.document = bannerDoc();
			const root = fakeEl("div");
			root.id = "passkey-portal-root";
			document.body.appendChild(root);
			bootPortal({ enabled: true, impersonated, credential_count: 1, nudge_state: { eligible: false } });
			await tick();
			await tick();
			assert.strictEqual(byClass(root, "passkey-card").getAttribute("data-name"), "WC-1");
			const controls = [byClass(root, "passkey-card-actions"), byClass(root, "passkey-card-add-row"), byClass(root, "passkey-only-row")];
			if (!impersonated) {
				assert.ok(controls.every(Boolean), "control: the user can add, rename, remove and switch");
				assert.strictEqual(findButton(root, n => n.textContent === "Reload"), null, "the /passkeys page offers no Reload button");
				continue;
			}
			assert.deepStrictEqual(controls, [null, null, null]);
			assert.strictEqual(byClass(root, "passkey-impersonated-notice").textContent, M.COPY.impersonatedNotice);
		}
	} finally { global.fetch = normalFetch; C.detectCapabilities = detectCapabilities; delete frappeObj.boot; }
});

// The /passkeys page with one card, for the card dialogs.
async function portalCards() {
	global.fetch = (url, opts) => String(url).includes("list_credentials")
		? Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: { site_rp_id: "example.com", credentials: [{ name: "WC-1", label: "Phone", enabled: 1, stale: false, usable: true }], passkey_only_login: 0 } }) })
		: normalFetch(url, opts);
	global.document = bannerDoc();
	const root = fakeEl("div");
	root.id = "passkey-portal-root";
	document.body.appendChild(root);
	bootPortal({ enabled: true, nudge_state: { eligible: false } });
	await tick(); await tick();
	return { root, click: (cls) => findNode(root, (n) => (n.className || "").split(" ").includes(cls)).click(), dialog: () => findLastNode(document.body, (n) => n.className === "passkey-dialog") };
}

test("portal remove and turning passkey-only on start focus on Cancel, and their action is btn-danger", async () => {
	const timers = [];
	try {
		for (const open of ["remove", "passkey-only"]) {
			const page = await portalCards();
			global.setTimeout = (fn) => { timers.push(fn); return 0; };
			if (open === "remove") page.click("passkey-delete");
			else {
				const toggle = findNode(page.root, (n) => (n.className || "").includes("passkey-only-toggle"));
				toggle.disabled = false; // one card: the switch needs two, but the dialog is what is under test
				toggle.checked = true;
				toggle.dispatch("change");
			}
			const buttons = [];
			(function walk(n) { if (n.tagName === "BUTTON") buttons.push(n); n.children.forEach(walk); })(page.dialog());
			let focused = null;
			buttons.forEach((b) => { b.focus = () => { focused = b; }; });
			timers.splice(0).forEach((fn) => fn());
			global.setTimeout = () => 0;
			assert.strictEqual(focused && focused.textContent, "Cancel", open);
			assert.ok(buttons[0].className.includes("btn-danger"), open + ": " + buttons[0].className);
		}
	} finally { global.setTimeout = () => 0; global.fetch = normalFetch; C.detectCapabilities = detectCapabilities; delete frappeObj.boot; }
});

test("portal rename suggests a name", async () => {
	try {
		const page = await portalCards();
		page.click("passkey-rename");
		assert.strictEqual(findNode(page.dialog(), (n) => n.type === "text").placeholder, "For example: My phone, Work laptop");
	} finally { global.fetch = normalFetch; C.detectCapabilities = detectCapabilities; delete frappeObj.boot; }
});

for (const site_rp_id of [null, "current.test"]) {
	test(`portal renders stale notices and Add visibility (${site_rp_id})`, async () => {
		const payload = { site_rp_id, credentials: [{ name: "old", rp_id: "old.test", enabled: 1, stale: true, usable: false }] };
		global.fetch = () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: payload }) });
		try {
			global.document = bannerDoc();
			const root = fakeEl("div"); root.id = "passkey-portal-root"; document.body.appendChild(root);
			bootPortal({ enabled: true, nudge_state: { eligible: false } });
			await tick(); await tick();
			assert.ok(findNode(root, n => n.className.includes("passkey-card-stale")));
			assert.ok(findNode(root, n => n.textContent === M.COPY[site_rp_id ? "staleNudgeBody" : "siteOffNotice"]));
			assert.strictEqual(!!findButton(root, n => n.textContent === M.COPY.staleNudgeCta), !!site_rp_id);
			assert.strictEqual(findButton(root, n => n.textContent === "Reload"), null, "no Reload button in the stale notice");
		} finally { global.fetch = normalFetch; }
	});
}

test("portal: after a QR sign-in the banner offers Add a passkey to this device, and the flag is consumed even when the cadence caps it", async () => {
	let flag;
	const storage = global.localStorage;
	global.localStorage = {
		getItem: (key) => (key === M.UPSELL_FLAG_KEY ? flag : null),
		removeItem: (key) => { if (key === M.UPSELL_FLAG_KEY) flag = null; },
	};
	C.detectCapabilities = () => Promise.resolve({ supported: true, uvpaa: true });
	try {
		for (const eligible of [true, false]) {
			flag = "1";
			global.document = bannerDoc();
			frappeObj.boot = { passkeys: { enabled: true, credential_count: 1, upsell_eligible: eligible, nudge_state: { eligible: false } } };
			mod.maybeEnforceOrNudge();
			await tick();
			assert.strictEqual(flag, null, "the flag is consumed (upsell_eligible " + eligible + ")");
			const bar = document.getElementById("passkey-portal-nudge");
			if (!eligible) { assert.strictEqual(bar, null, "the cadence caps it"); continue; }
			assert.strictEqual(findNode(bar, (n) => n.tagName === "STRONG").textContent, M.COPY.upsellTitle);
			assert.strictEqual(bar.getAttribute("aria-label"), M.COPY.upsellTitle);
			assert.ok(findNode(bar, (n) => n.textContent === " " + M.COPY.upsellBody), "the upsell copy, not the nudge's");
		}
	} finally {
		global.localStorage = storage; C.detectCapabilities = detectCapabilities; delete frappeObj.boot;
	}
});

test("portal cards: a list request that can't reach the server says so, as an alert", async () => {
	global.fetch = (url, opts) => String(url).includes(M.MANAGE_METHODS.list) ? Promise.reject(new TypeError("Failed to fetch")) : normalFetch(url, opts);
	try {
		global.document = bannerDoc();
		const root = fakeEl("div"); root.id = "passkey-portal-root"; document.body.appendChild(root);
		bootPortal({ enabled: true, nudge_state: { eligible: false } });
		await tick(); await tick();
		const error = findNode(root, (n) => (n.className || "").includes("passkey-cards-error"));
		assert.ok(error, "the failure replaces the loading line");
		assert.strictEqual(error.textContent, "Couldn't load your passkeys.");
		assert.strictEqual(error.getAttribute("role"), "alert", "screen readers hear it");
	} finally { global.fetch = normalFetch; C.detectCapabilities = detectCapabilities; delete frappeObj.boot; }
});

test("portal call: a success's server messages open the portal's own message dialog", async () => {
	const warning = { message: "Some of a@example.com's sessions may still be signed in: see <a href=\"https://example.com/r\">recovery</a>.", indicator: "orange" };
	global.fetch = () => Promise.resolve({
		ok: true, status: 200,
		json: () => Promise.resolve({ message: { deleted: "x" }, _server_messages: JSON.stringify([JSON.stringify(warning)]) }),
	});
	try {
		global.document = makeDoc();
		const result = await frappeObj.passkeys.call("passkeys.api.credentials.delete_credential", { name: "x" });
		assert.deepStrictEqual(result, { deleted: "x" });
		const overlay = global.document.body.children[0];
		assert.ok(overlay, "the message dialog is open");
		const title = findNode(overlay, (n) => (n.className || "").includes("passkey-dialog-title"));
		assert.strictEqual(title.textContent, "Message");
		assert.strictEqual(title.className, "passkey-dialog-title indicator orange");
		assert.strictEqual(findNode(overlay, (n) => n.className === "passkey-server-message").innerHTML, warning.message);
		findButton(overlay, (b) => b.textContent === "Close").click();
		assert.strictEqual(global.document.body.children.length, 0, "Close closes it");
	} finally { global.fetch = normalFetch; }
});

test("portal confirm: after a closed passkey prompt the same dialog shows the choices again and says no passkey was used", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	const choice = { action: "myapp.pay", actionLabel: "Pay invoice", canPasskey: true, canPassword: true, cancel() {} };
	const primary = (b) => (b.className || "").includes("btn-primary");
	const first = ui.chooseMethod(choice);
	findButton(global.document.body, primary).click();
	assert.strictEqual(await first, "passkey");
	ui.announce("Waiting for your passkey…");
	const again = ui.chooseMethod(choice);
	ui.promptClosed(choice);
	assert.strictEqual(global.document.body.children.length, 1, "one dialog, still open");
	const box = findLastNode(global.document.body, (n) => n.className === "passkey-confirm-msg");
	assert.strictEqual(box.textContent,
		"No passkey was used. To try again, choose Confirm with passkey, or use your password instead.");
	assert.strictEqual(box.getAttribute("aria-live"), "polite");
	findLastNode(global.document.body, (n) => n.tagName === "BUTTON" && primary(n)).click();
	assert.strictEqual(await again, "passkey", "the new choice answers");
	ui.promptClosed({ canPassword: false });
	assert.strictEqual(findLastNode(global.document.body, (n) => n.className === "passkey-confirm-msg").textContent,
		"No passkey was used. To try again, choose Confirm with passkey.");
	pressEscape();
});

test("portal confirm: the password step offers Use a passkey instead only when the engine passes usePasskey", async () => {
	global.document = makeDoc();
	const ui = mod.makeConfirmUI();
	let used = 0;
	let cancels = 0;
	let answered = false;
	ui.collectPassword({ action: "myapp.pay", usePasskey: () => { used += 1; }, cancel: () => { cancels += 1; } })
		.then(() => { answered = true; }, () => { answered = true; });
	const switchButton = findButton(global.document.body, (b) => b.textContent === "Use a passkey instead");
	assert.ok(switchButton);
	switchButton.click();
	switchButton.click();
	assert.strictEqual(used, 1, "once");
	assert.ok(findButton(global.document.body, (b) => b.textContent === "Confirm"), "the fake keeps old nodes");
	findButton(global.document.body, (b) => b.textContent === "Confirm").click();
	await tick();
	assert.strictEqual(answered, false, "the old Confirm sends no password");
	pressEscape();
	assert.strictEqual(cancels, 1, "a close after the switch still cancels");

	global.document = makeDoc();
	mod.makeConfirmUI().collectPassword({ action: "myapp.pay" }).catch(() => {});
	assert.strictEqual(findButton(global.document.body, (b) => b.textContent === "Use a passkey instead"), null);
	pressEscape();
});
