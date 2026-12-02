// passkey_enforce_desk.test.js — the desk enforcement interstitial's DEFER-on-dismiss
// contract (grace-evasion fix).
//
// The non-blocking enforce gate must spend exactly one grace login however it closes:
// an explicit "Remind me later" click already recorded a DEFER, but before the fix an
// Esc / backdrop / close-X dismissal recorded nothing — so a capable user could press
// Esc every session and be nagged forever without grace ever being spent. The fix wires
// a `hide.bs.modal` handler (guarded by `_acted`) mirroring the sibling nudge dialog.
//
// No bench / no jsdom — a hand-rolled DOM + a mock frappe.ui.Dialog (whose .hide() fires
// the registered hide.bs.modal handlers, as Bootstrap does on any dismissal route),
// loaded through the desk bundle's node seam. Each `node --test` file gets its own
// process, so these globals never leak into the pure suites.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");

const C = require("../../public/js/passkey_common.bundle.js");
const M = require("../../public/js/passkey_manage_common.bundle.js");
const H = require("../../public/js/passkey_headless.bundle.js"); // before `window` exists: publishes nothing

// Node 21+ ships a getter-only global `navigator`, so a plain assignment is silently
// ignored and the bundle would see Node's navigator (no `credentials`).
function installNavigator(value) {
	Object.defineProperty(globalThis, "navigator", { configurable: true, enumerable: true, value, writable: true });
}

// Node 18 has no global CustomEvent (Node 19 added it); every browser does, and the bundle fires
// `passkey:changed` with one after a passkey change.
if (typeof globalThis.CustomEvent !== "function") {
	globalThis.CustomEvent = class CustomEvent {
		constructor(type, init) { this.type = type; this.detail = init && init.detail; }
	};
}

// Swallow load-time timers (the bundle schedules onReady via setTimeout at boot).
global.setTimeout = function () { return 0; };
global.clearTimeout = function () {};

// ------------------------------------------------------------- minimal DOM (no jsdom)
function fakeEl(tag) {
	const node = {
		tagName: String(tag || "").toUpperCase(),
		className: "", textContent: "", innerHTML: "", type: "",
		_attrs: {}, _listeners: {}, children: [], parentNode: null,
		setAttribute(k, v) { node._attrs[k] = v; },
		getAttribute(k) { return node._attrs[k]; },
		appendChild(c) { c.parentNode = node; node.children.push(c); return c; },
		removeChild(c) { const i = node.children.indexOf(c); if (i >= 0) node.children.splice(i, 1); c.parentNode = null; return c; },
		addEventListener(type, fn) { (node._listeners[type] = node._listeners[type] || []).push(fn); },
		removeEventListener(type, fn) { const a = node._listeners[type]; if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
		dispatch(type, ev) { (node._listeners[type] || []).slice().forEach((fn) => fn(ev || {})); },
		click() { node.dispatch("click", {}); },
		classList: { contains(c) { return node.className.split(" ").includes(c); }, add(c) { node.className += " " + c; } },
		focus() {},
		querySelector() { return null; },
		querySelectorAll() { return []; },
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

// A mock frappe.ui.Dialog. .hide() fires the hide.bs.modal handlers registered via
// $wrapper.on — the one path every real dismissal (Esc / backdrop / X / programmatic)
// funnels through. It is intentionally NOT idempotent so a repeated hide exercises the
// bundle's own `_acted` guard rather than a mock-side dedup.
function makeDialogClass() {
	const instances = [];
	function Dialog(opts) {
		const self = this;
		this.opts = opts || {};
		this._body = fakeEl("div");
		this._wrap = {};
		this.$body = { get() { return self._body; } };
		this.$wrapper = {
			modal() {},
			attr() { return this; },
			on(type, fn) { (self._wrap[type] = self._wrap[type] || []).push(fn); return this; },
		};
		this.header = { find() { return { hide() {} }; } };
		this._footer = fakeEl("div");
		// Frappe's custom_actions is a jQuery set; find(".cls").remove() drops matching buttons.
		this.custom_actions = {
			find(selector) {
				const cls = selector.replace(/^\./, "");
				return { remove() { self._footer.children.filter((b) => b.className.split(" ").includes(cls)).forEach((b) => self._footer.removeChild(b)); } };
			},
		};
		this.shown = false; this.hidden = false;
		instances.push(this);
	}
	function footerButton(self, label, fn, className) {
		const b = fakeEl("button");
		b.className = className;
		b.textContent = label;
		b.addEventListener("click", fn);
		b.remove = () => { self._footer.removeChild(b); };
		self._footer.appendChild(b);
		return b;
	}
	Dialog.prototype.set_primary_action = function (label, fn) {
		if (this._primary) this._footer.removeChild(this._primary);
		this._primary = footerButton(this, label, fn, "btn btn-primary btn-sm btn-modal-primary");
	};
	Dialog.prototype.set_secondary_action_label = function (label) {
		this._secondaryLabel = label;
		if (this._secondary) this._secondary.textContent = label;
	};
	Dialog.prototype.set_secondary_action = function (fn) {
		if (this._secondary) this._footer.removeChild(this._secondary);
		this._secondary = footerButton(this, this._secondaryLabel || "", fn, "btn btn-secondary btn-sm btn-modal-secondary");
	};
	// Like Frappe, add_custom_action returns nothing.
	Dialog.prototype.add_custom_action = function (label, fn, cssClass) {
		footerButton(this, label, fn, "btn btn-secondary btn-sm " + (cssClass || ""));
	};
	Dialog.prototype.set_title = function (title) { this.title = title; };
	Dialog.prototype.show = function () { this.shown = true; this.hidden = false; this.showCount = (this.showCount || 0) + 1; };
	// Bootstrap fires hide.bs.modal, then hidden.bs.modal once the modal is gone. Like
	// Bootstrap 4, hide() is a no-op while a show transition is running.
	Dialog.prototype.hide = function () {
		if (this.isTransitioning) return;
		this.hidden = true;
		(this._wrap["hide.bs.modal"] || []).slice().forEach((fn) => fn());
		(this._wrap["hidden.bs.modal"] || []).slice().forEach((fn) => fn());
	};
	Dialog.instances = instances;
	return Dialog;
}

// ------------------------------------------------------------ record-enforcement probe
const fetchLog = [];
global.fetch = function (url, opts) {
	let body = {};
	try { body = JSON.parse((opts && opts.body) || "{}"); } catch (e) { /* ignore */ }
	fetchLog.push({ url: String(url), body });
	return Promise.resolve({ ok: true, status: 200, json() { return Promise.resolve({ message: {} }); } });
};
function deferCount() {
	return fetchLog.filter((f) => f.url.includes("record_enforcement") && f.body.event === M.ENFORCE_EVENTS.DEFER).length;
}

const Dialog = makeDialogClass();
const bootHooks = [];
const frappeObj = { passkeys_common: C, passkeys_manage_common: M, ui: { Dialog }, after_ajax: (fn) => bootHooks.push(fn) };
global.frappe = frappeObj; // the bundle uses a bare `frappe.ui.Dialog`
global.document = (function () {
	const doc = { readyState: "complete", createElement: (tag) => fakeEl(tag), getElementById: () => null, addEventListener() {}, removeEventListener() {} };
	doc.body = fakeEl("body");
	doc.documentElement = doc.body;
	return doc;
})();
global.window = { frappe: frappeObj, localStorage: { getItem: () => null, setItem() {}, removeItem() {} } };
global.localStorage = global.window.localStorage;
global.location = { hostname: "example.com" };

const mod = require("../../public/js/passkey_desk.bundle.js");
assert.strictEqual(typeof mod.showEnforceDialog, "function", "node test seam must export showEnforceDialog");
frappeObj.ui.form = { on() {} };
const userForm = require("../../public/js/user_passkeys.js"); // another user's section on the User form

test("desk boot: the Desk hook registers even when a CommonJS `module` wrapper exists", () => {
	// The asset build defines `module` in the browser; the nudge/enforcement boot must still run.
	assert.strictEqual(bootHooks.length, 1, "frappe.after_ajax(onReady) was registered once");
});

test("desk enforce: dismissing a non-blocking gate WITHOUT acting records exactly one defer", () => {
	fetchLog.length = 0;
	Dialog.instances.length = 0;
	mod.showEnforceDialog({}, { blocking: false, graceRemaining: 2 });
	const d = Dialog.instances[Dialog.instances.length - 1];
	assert.ok(d, "a dialog was created");
	assert.strictEqual(deferCount(), 0, "opening the gate records nothing");

	d.hide(); // Esc / backdrop / close-X all fire hide.bs.modal
	assert.strictEqual(deferCount(), 1, "an unacted dismissal spends exactly one grace login");

	d.hide(); // a repeated dismissal must not double-count — the _acted guard holds
	assert.strictEqual(deferCount(), 1, "a repeated hide does not double-record");
});

test("desk enforce: the explicit 'Remind me later' records ONE defer and its follow-on hide adds none", () => {
	fetchLog.length = 0;
	Dialog.instances.length = 0;
	mod.showEnforceDialog({}, { blocking: false, graceRemaining: 3 });
	const d = Dialog.instances[Dialog.instances.length - 1];
	const later = findButton(d._footer, (b) => (b.textContent || "").includes("Remind me later"));
	assert.ok(later, "the 'Remind me later' button is present while grace remains");

	later.click(); // records DEFER, then hides — the hide handler must see _acted and no-op
	assert.strictEqual(deferCount(), 1, "exactly one defer from the explicit action (the hide handler does not double it)");
});

test("desk enforce: a blocking (grace-exhausted) gate wires no dismissal defer", () => {
	fetchLog.length = 0;
	Dialog.instances.length = 0;
	mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const d = Dialog.instances[Dialog.instances.length - 1];
	d.hide();
	assert.strictEqual(deferCount(), 0, "a blocking gate is static and has no grace left — it never records a defer");
});

function incapableCount() {
	return fetchLog.filter((f) => f.url.includes("record_enforcement") && f.body.event === M.ENFORCE_EVENTS.INCAPABLE).length;
}
function escapeLink(d) {
	const labels = [M.COPY.enforceCantSetUp, M.COPY.enforceContactAdmin];
	return findButton(d._footer, (b) => labels.includes(b.textContent));
}

test("desk enforce: a blocking gate is built static + keep_open and re-opens when the router hides it", () => {
	Dialog.instances.length = 0;
	mod.showEnforceDialog({ enforcement: { incapable_policy: "block_notify" } }, { blocking: true, graceRemaining: 0 });
	const d = Dialog.instances.at(-1);
	// Frappe's Esc handler skips `static` dialogs; container.change_to skips `keep_open` ones.
	assert.strictEqual(d.opts.static, true, "Esc / backdrop / close-X must not dismiss a blocking gate");
	assert.strictEqual(d.opts.keep_open, true, "a desk page switch must not hide a blocking gate");
	assert.strictEqual(d.showCount, 1);
	d.hide(); // frappe.ui.hide_open_dialog() on a route change hides it regardless of static/keep_open
	assert.strictEqual(d.hidden, false, "the blocking gate is back on screen after a forced hide");
	assert.strictEqual(d.showCount, 2);
});

test("desk enforce: a non-blocking gate stays dismissible", () => {
	fetchLog.length = 0;
	Dialog.instances.length = 0;
	mod.showEnforceDialog({}, { blocking: false, graceRemaining: 4 }); // a grace count no other test defers
	const d = Dialog.instances.at(-1);
	assert.ok(!d.opts.static, "a gate with grace left can be dismissed with Esc");
	assert.ok(!d.opts.keep_open, "a gate with grace left closes on navigation");
	d.hide();
	assert.strictEqual(d.hidden, true, "a dismissed non-blocking gate stays closed");
	assert.strictEqual(d.showCount, 1);
	assert.strictEqual(deferCount(), 1, "the dismissal still spends one grace login");
});

test("desk enforce: the blocking gate's escape is labelled by what it does under each policy", () => {
	fetchLog.length = 0;
	Dialog.instances.length = 0;
	mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const degrade = Dialog.instances[Dialog.instances.length - 1];
	const cantSetUp = escapeLink(degrade);
	assert.strictEqual(cantSetUp.textContent, M.COPY.enforceCantSetUp, "Degrade notifies nobody, so it must not promise an admin");
	cantSetUp.click();
	assert.strictEqual(degrade.hidden, true, "under Degrade the escape lets the user through");
	assert.strictEqual(incapableCount(), 1, "the incapable claim is still recorded");

	mod.showEnforceDialog({ enforcement: { incapable_policy: "block_notify" } }, { blocking: true, graceRemaining: 0 });
	const notify = Dialog.instances[Dialog.instances.length - 1];
	const contact = escapeLink(notify);
	assert.strictEqual(contact.textContent, M.COPY.enforceContactAdmin);
	contact.click();
	assert.strictEqual(notify.hidden, false, "Block + Notify Admin keeps the gate up");
	assert.strictEqual(notify.title, "Ask your administrator for help", "the title no longer says to set one up to continue");
	assert.ok(findNode(notify._body, (n) => n.textContent === "We've recorded that you can't set up a passkey on this device. Ask your administrator what to do next, or try again on a device with a fingerprint, face or screen lock."),
		"the notice claims no delivery and says what to do next");
	assert.strictEqual(notify._primary.textContent, "Try again");
	const signOuts = notify._footer.children.filter((b) => b.textContent === M.COPY.enforceSignOut);
	assert.strictEqual(signOuts.length, 1, "exactly one Sign out button after Contact administrator");
});

test("desk enforce: the required prompt's body says whether it can still be put off", () => {
	Dialog.instances.length = 0;
	mod.showEnforceDialog({}, { blocking: false, graceRemaining: 2 });
	const later = Dialog.instances.at(-1);
	assert.strictEqual(later.opts.title, "Add a passkey to your account");
	assert.ok(findNode(later._body, (n) => n.textContent === "Your organization requires a passkey. It only takes a moment: use your fingerprint, face, screen lock or a security key. Once your skips run out, this request can't be put off."));
	assert.ok(findButton(later._footer, (b) => b.textContent === "Remind me later (skips left: 2)"));
	assert.strictEqual(later._primary.textContent, "Add a passkey");
	later._acted = true; // closing it here is not the user's skip
	mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const blocking = Dialog.instances.at(-1);
	assert.ok(findNode(blocking._body, (n) => n.textContent === "Your organization requires a passkey, and this request can't be put off. It only takes a moment: use your fingerprint, face, screen lock or a security key."));
});

test("desk enforce: a blocking gate stays closed once the user takes an exit", () => {
	Dialog.instances.length = 0;
	mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const d = Dialog.instances.at(-1);
	escapeLink(d).click(); // Degrade escape (the incapable claim was already recorded above)
	assert.strictEqual(d.hidden, true, "an explicit exit is not undone by the re-open guard");
	assert.strictEqual(d.showCount, 1);
});

test("desk enforce: an exit taken during the gate's show animation still closes it", () => {
	Dialog.instances.length = 0;
	mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
	const d = Dialog.instances.at(-1);
	d.isTransitioning = true; // the reopen animation after a route change
	escapeLink(d).click();
	assert.strictEqual(d.hidden, false, "Bootstrap discarded the hide mid-transition");
	d.isTransitioning = false;
	(d._wrap["shown.bs.modal"] || []).forEach((fn) => fn());
	assert.strictEqual(d.hidden, true, "the gate closes once the show transition settles");
	assert.strictEqual(d.showCount, 1, "the closed gate does not reopen itself");
});

const tick = () => new Promise((resolve) => setImmediate(resolve));
const normalFetch = global.fetch;
function shownCount() { return fetchLog.filter((f) => f.body.event === M.NUDGE_EVENTS.SHOWN).length; }

test("desk nudge: SHOWN follows show, and a constructor failure spends nothing", () => {
	fetchLog.length = 0;
	global.fetch = (url, opts) => {
		assert.strictEqual(Dialog.instances.at(-1).shown, true);
		return normalFetch(url, opts);
	};
	frappeObj.boot = {};
	try {
		mod.showNudgeDialog({}, false);
		assert.strictEqual(shownCount(), 1);
		frappeObj.ui.Dialog = function () { throw new Error("render failed"); };
		assert.throws(() => mod.showNudgeDialog({}, false), /render failed/);
		assert.strictEqual(shownCount(), 1);
	} finally { frappeObj.ui.Dialog = Dialog; global.fetch = normalFetch; delete frappeObj.boot; }
});

function findClass(root, cls) {
	if (!root) return null;
	if ((root.className || "").includes(cls)) return root;
	for (const c of root.children) { const f = findClass(c, cls); if (f) return f; }
	return null;
}

test("desk opt-out keeps the dialog until saved; a failure shows a visible alert and stays retryable", async () => {
	frappeObj.boot = {};
	frappeObj.show_alert = () => {};
	try {
		for (const outcome of [true, false, "reject"]) {
			let settle = () => {};
			global.fetch = (url, opts) => {
				let body = {};
				try { body = JSON.parse(opts.body); } catch (e) { /* ignore */ }
				if (body.event !== M.NUDGE_EVENTS.OPT_OUT) return normalFetch(url, opts);
				return new Promise((resolve, reject) => {
					settle = () => outcome === "reject" ? reject(new Error("offline")) :
						resolve({ ok: outcome, status: outcome ? 200 : 500, json: () => Promise.resolve({}) });
				});
			};
			mod.showNudgeDialog({}, false);
			const d = Dialog.instances.at(-1);
			const never = findButton(d._footer, (b) => b.textContent === M.COPY.nudgeNever);
			never.click();
			assert.strictEqual(d.hidden, false, "dialog stays while the opt-out is in flight");
			settle();
			await tick();
			if (outcome === true) { assert.strictEqual(d.hidden, true); continue; }
			assert.strictEqual(d.hidden, false, "dialog stays after a failed opt-out");
			const error = findClass(d._body, "passkey-nudge-error");
			assert.strictEqual(error.getAttribute("role"), "alert");
			assert.strictEqual(error.textContent, M.COPY.nudgeSaveFailed);
			global.fetch = normalFetch;
			never.click(); // retry succeeds
			await tick();
			assert.strictEqual(d.hidden, true, "retry closes the dialog");
		}
	} finally { global.fetch = normalFetch; delete frappeObj.boot; delete frappeObj.show_alert; }
});

test("desk upsell: consumes the flag even when server cadence caps it", async () => {
	let flag = "1";
	const storage = global.localStorage;
	global.localStorage = window.localStorage = {
		getItem: (key) => key === M.UPSELL_FLAG_KEY ? flag : null,
		removeItem: (key) => { if (key === M.UPSELL_FLAG_KEY) flag = null; },
	};
	frappeObj.boot = { passkeys: { upsell_eligible: false, nudge_state: { eligible: false } } };
	Dialog.instances.length = 0;
	try {
		mod.maybeNudge();
		await tick();
		assert.strictEqual(flag, null);
		assert.strictEqual(Dialog.instances.length, 0);
	} finally { global.localStorage = window.localStorage = storage; delete frappeObj.boot; }
});

test("desk capped Degrade falls through without showing any prompt", async () => {
	frappeObj.boot = { passkeys: {
		credential_count: 0, nudge_state: { eligible: false }, upsell_eligible: false,
		enforcement: { effective: "enforce", in_scope: true, incapable_policy: "degrade", degrade_nudge_eligible: false },
	} };
	Dialog.instances.length = 0;
	fetchLog.length = 0;
	mod.maybeNudge();
	await tick();
	assert.strictEqual(Dialog.instances.length, 0);
	assert.strictEqual(shownCount(), 0);
	delete frappeObj.boot;
});

test("desk conditional create: unsuccessful attempts fall back once, abort and credentials do not", async () => {
	window.PublicKeyCredential = {
		getClientCapabilities: () => Promise.resolve({ conditionalCreate: true }),
		parseCreationOptionsFromJSON: (options) => { if (!options) throw new Error("invalid options"); return options; },
	};
	frappeObj.boot = { passkeys: {
		nudge_state: { eligible: true }, upsell_eligible: false,
		conditional_create: true, post_login_method: "password",
	} };
	try {
		for (const outcome of ["NotAllowedError", "AbortError", "credential", "null", "begin_failed", "bad_options", "network", "verify_failed", "verify_network"]) {
			Dialog.instances.length = 0;
			fetchLog.length = 0;
			installNavigator({ credentials: { create: () => {
				if (["credential", "verify_failed", "verify_network"].includes(outcome)) return Promise.resolve({ toJSON: () => ({ id: "created" }) });
				if (outcome === "null") return Promise.resolve(null);
				return Promise.reject(Object.assign(new Error(outcome), { name: outcome }));
			} } });
			global.fetch = (url, opts) => {
				if (url.includes("begin_registration")) {
					if (outcome === "network") return Promise.reject(new Error("offline"));
					return Promise.resolve({ ok: outcome !== "begin_failed", json: () => Promise.resolve({ message: {
						options: outcome === "bad_options" ? null : {}, state_id: "state",
					} }) });
				}
				if (url.includes("verify_registration") && outcome === "verify_network") return Promise.reject(new Error("offline"));
				if (url.includes("verify_registration") && outcome === "verify_failed") {
					return Promise.resolve({ ok: false, status: 417, json: () => Promise.resolve({}) });
				}
				if (url.includes("record_nudge")) assert.strictEqual(Dialog.instances.at(-1).shown, true);
				return normalFetch(url, opts);
			};
			let dialogsWhenEvaluated = null;
			document.documentElement.setAttribute = (k) => {
				if (k === "data-passkeys-nudge-evaluated") dialogsWhenEvaluated = Dialog.instances.length;
			};
			await mod.maybeNudge();
			const expected = ["AbortError", "credential"].includes(outcome) ? 0 : 1;
			assert.strictEqual(Dialog.instances.length, expected, outcome);
			assert.strictEqual(shownCount(), expected, outcome);
			assert.strictEqual(dialogsWhenEvaluated, expected, "evaluated marker waits for the fallback: " + outcome);
			if (outcome === "credential") assert.ok(fetchLog.some((f) => f.url.includes("verify_registration")));
		}
	} finally { global.fetch = normalFetch; delete window.PublicKeyCredential; delete frappeObj.boot; }
});

test("desk conditional create: a throwing fallback is contained and still marks evaluation", async () => {
	window.PublicKeyCredential = { getClientCapabilities: () => Promise.resolve({ conditionalCreate: true }) };
	frappeObj.boot = { passkeys: {
		nudge_state: { eligible: true }, upsell_eligible: false,
		conditional_create: true, post_login_method: "password",
	} };
	global.fetch = () => Promise.resolve({ ok: false, status: 500, json: () => Promise.resolve({}) }); // begin fails
	frappeObj.ui.Dialog = function () { throw new Error("render failed"); };
	let evaluated = false;
	document.documentElement.setAttribute = (k) => { if (k === "data-passkeys-nudge-evaluated") evaluated = true; };
	try {
		await mod.maybeNudge(); // resolves: no unhandled rejection
		assert.strictEqual(evaluated, true);
	} finally {
		frappeObj.ui.Dialog = Dialog; global.fetch = normalFetch;
		delete window.PublicKeyCredential; delete frappeObj.boot;
	}
});

// ------------------------------------------------------------ impersonation
// A session impersonating the user must meet no gate (a blocking one would wall
// them out of the user's Desk), record nothing against the user, and change nothing.

const BLOCKING_VERDICT = {
	credential_count: 0, nudge_state: { eligible: true }, upsell_eligible: true,
	enforcement: { effective: "enforce", in_scope: true, blocking: true, grace_remaining: 0, incapable_policy: "block_notify" },
};

test("desk impersonation: a blocking verdict opens no gate and records nothing; signals are skipped", async () => {
	frappeObj.container = { page: {} }; // onReady runs maybeNudge at once
	try {
		for (const impersonated of [false, true]) {
			frappeObj.boot = { passkeys: Object.assign({ enabled: true, impersonated }, BLOCKING_VERDICT) };
			Dialog.instances.length = 0;
			fetchLog.length = 0;
			bootHooks[0]();
			await tick();
			const signals = fetchLog.filter((f) => f.url.includes("get_signal_data")).length;
			if (!impersonated) {
				assert.strictEqual(Dialog.instances.length, 1, "control: the user meets the blocking gate");
				assert.strictEqual(signals, 1, "control: the user's browser refreshes its signals");
				continue;
			}
			assert.strictEqual(Dialog.instances.length, 0);
			assert.strictEqual(fetchLog.length, 0, "no nudge, enforcement or signal call");
		}
	} finally { delete frappeObj.container; delete frappeObj.boot; }
});

function byClassName(root, cls) {
	return findNode(root, (n) => (n.className || "").split(" ").includes(cls));
}

test("desk impersonation: the cards are read-only", async () => {
	global.fetch = (url, opts) => {
		if (!String(url).includes("list_credentials")) return normalFetch(url, opts);
		const message = { site_rp_id: "example.com", credentials: [{ name: "WC-1", label: "Phone", enabled: 1, stale: false, usable: true }], passkey_only_login: 0 };
		return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message }) });
	};
	try {
		for (const impersonated of [false, true]) {
			frappeObj.boot = { passkeys: { enabled: true, impersonated } };
			const root = fakeEl("div");
			root.classList = { add() {} };
			await frappeObj.passkeys.manage.renderCards(root, { root });
			assert.strictEqual(byClassName(root, "passkey-card").getAttribute("data-name"), "WC-1");
			const controls = [
				byClassName(root, "passkey-card-actions"),
				byClassName(root, "passkey-card-add-row"),
				byClassName(root, "passkey-only-row"),
			];
			if (!impersonated) {
				assert.ok(controls.every(Boolean), "control: the user can add, rename, remove and switch");
				continue;
			}
			assert.deepStrictEqual(controls, [null, null, null]);
			assert.strictEqual(byClassName(root, "passkey-impersonated-notice").textContent, M.COPY.impersonatedNotice);
		}
	} finally { global.fetch = normalFetch; delete frappeObj.boot; }
});

const ONE_CARD = { site_rp_id: "example.com", credentials: [{ name: "WC-1", label: "Phone", enabled: 1, stale: false, usable: true }], passkey_only_login: 0 };

test("desk cards: a list request that can't reach the server says so, as an alert", async () => {
	global.fetch = (url, opts) => String(url).includes(M.MANAGE_METHODS.list) ? Promise.reject(new TypeError("Failed to fetch")) : normalFetch(url, opts);
	frappeObj.boot = { passkeys: { enabled: true } };
	try {
		const root = fakeEl("div");
		root.classList = { add() {} };
		await frappeObj.passkeys.manage.renderCards(root, { root });
		const error = byClassName(root, "passkey-cards-error");
		assert.strictEqual(error.textContent, "Couldn't load your passkeys.");
		assert.strictEqual(error.getAttribute("role"), "alert", "screen readers hear it");
	} finally { global.fetch = normalFetch; delete frappeObj.boot; }
});

test("desk rename: a refused or dropped rename closes the dialog and says why", async () => {
	const REFUSED = "A passkey label can't be longer than 64 characters.";
	const refused = () => Promise.resolve({ ok: false, status: 417, json: () => Promise.resolve({ exc_type: "ValidationError", _server_messages: JSON.stringify([JSON.stringify({ message: REFUSED })]) }) });
	const dropped = () => Promise.reject(new TypeError("Failed to fetch"));
	const shown = [];
	frappeObj.msgprint = (message) => shown.push(message);
	frappeObj.passkeys.headless = H.createHeadless({ common: C, post: C.post, manageMethods: M.MANAGE_METHODS, translate: C.t });
	frappeObj.boot = { passkeys: { enabled: true } };
	try {
		for (const [answer, message] of [[refused, REFUSED], [dropped, "Couldn't rename the passkey."]]) {
			global.fetch = (url, opts) => {
				if (String(url).includes(M.MANAGE_METHODS.list)) return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: ONE_CARD }) });
				return String(url).includes(M.MANAGE_METHODS.rename) ? answer() : normalFetch(url, opts);
			};
			const root = fakeEl("div");
			root.classList = { add() {} };
			await frappeObj.passkeys.manage.renderCards(root, { root });
			Dialog.instances.length = 0;
			shown.length = 0;
			byClassName(root, "passkey-rename").click();
			const d = Dialog.instances[0];
			assert.strictEqual(d.opts.fields[0].placeholder, "For example: My phone, Work laptop");
			d.opts.primary_action({ label: "x".repeat(80) });
			await tick(); await tick();
			assert.strictEqual(d.hidden, true, "the dialog closed");
			assert.deepStrictEqual(shown.map((m) => m.message), [C.escapeHtml(message)], "and says why");
		}
	} finally {
		global.fetch = normalFetch;
		delete frappeObj.msgprint; delete frappeObj.passkeys.headless; delete frappeObj.boot;
	}
});

// The page's live region and Frappe's toasts, as the desk reports results.
function watchResults() {
	const seen = { alerts: [] };
	const byId = global.document.getElementById;
	global.document.getElementById = (id) => findNode(global.document.body, (n) => n.id === id);
	global.document.dispatchEvent = () => {};
	frappeObj.show_alert = (alert) => seen.alerts.push([alert.message, alert.indicator]);
	seen.spoken = () => (global.document.getElementById(C.LIVE_REGION_ID) || {}).textContent;
	seen.stop = () => { global.document.getElementById = byId; delete global.document.dispatchEvent; delete frappeObj.show_alert; };
	return seen;
}

test("Not now, Esc or Don't ask again on the desk reminder says where to add a passkey later", async () => {
	const menu = [{ item_label: "My Passkeys", item_type: "Action" }];
	const cases = [
		[menu, "You can add a passkey any time from My Passkeys in your user menu."],
		// v16 with the item hidden by an admin: its My Settings is a dialog whose View Full Profile opens the form.
		[[{ item_label: "My Passkeys", hidden: 1 }], "You can add a passkey any time from My Settings: choose View Full Profile, then Passkeys."],
		[undefined, "You can add a passkey any time in My Settings, under Passkeys."], // v15: core never synced the item
	];
	const seen = watchResults();
	try {
		for (const [dropdown, where] of cases) {
			for (const exit of ["later", "escape", "never"]) {
				frappeObj.boot = { navbar_settings: dropdown && { settings_dropdown: dropdown } };
				seen.alerts.length = 0;
				mod.showNudgeDialog({}, false);
				const d = Dialog.instances.at(-1);
				if (exit === "escape") d.hide();
				else findButton(d._footer, (b) => b.textContent === M.COPY[exit === "later" ? "nudgeLater" : "nudgeNever"]).click();
				await tick();
				assert.deepStrictEqual(seen.alerts, [[where, "blue"]], exit);
			}
		}
		frappeObj.boot = { navbar_settings: { settings_dropdown: menu } };
		frappeObj.passkeys.headless = { register: () => new Promise(() => {}) };
		seen.alerts.length = 0;
		mod.showNudgeDialog({}, false);
		findButton(Dialog.instances.at(-1)._footer, (b) => b.textContent === M.COPY.nudgeCta).click();
		assert.ok(!seen.alerts.some((alert) => alert[0].startsWith("You can add a passkey any time")), "Add a passkey says nothing about later");
	} finally { seen.stop(); delete frappeObj.boot; delete frappeObj.passkeys.headless; }
});

// show_alert's toast speaks for itself (v15 role=alert, v16 role=status), so the live region only
// drops a stale progress line: a screen reader hears each result once.
test("desk add: success and a closed prompt each show a toast, spoken once, and clear the progress announcement", async () => {
	const seen = watchResults();
	let answer;
	installNavigator({ credentials: { create() {} } });
	frappeObj.passkeys.headless = { register: () => answer() };
	try {
		answer = () => Promise.resolve({});
		frappeObj.passkeys.manage.triggerAdd({});
		await tick();
		assert.deepStrictEqual(seen.alerts, [["Passkey added.", "green"]]);
		assert.strictEqual(seen.spoken(), "", "the toast is not spoken a second time through the live region");
		answer = () => Promise.reject(Object.assign(new Error("closed"), { code: "user_cancelled" }));
		frappeObj.passkeys.manage.triggerAdd({});
		assert.strictEqual(seen.spoken(), "Follow your device's prompt to add a passkey…");
		await tick();
		assert.deepStrictEqual(seen.alerts[1], ["No passkey was added — the prompt was closed.", "blue"]);
		assert.strictEqual(seen.spoken(), "", "the stale progress line is cleared, and the toast alone speaks");
	} finally { seen.stop(); delete frappeObj.passkeys.headless; }
});

test("desk gate: progress, a closed prompt and a failure show inside the gate, which stays open", async () => {
	let fail;
	installNavigator({ credentials: { create() {} } });
	frappeObj.passkeys.headless = { register: () => new Promise((resolve, reject) => { fail = reject; }) };
	frappeObj.msgprint = () => assert.fail("no msgprint stacked over the gate");
	const line = (d) => findNode(d._body, (n) => n.getAttribute("aria-live") === "polite");
	try {
		Dialog.instances.length = 0;
		mod.showEnforceDialog({ enforcement: { incapable_policy: "degrade" } }, { blocking: true, graceRemaining: 0 });
		const d = Dialog.instances.at(-1);
		d._primary.click();
		assert.strictEqual(line(d).textContent, "Follow your device's prompt to add a passkey…");
		fail(Object.assign(new Error("closed"), { code: "user_cancelled" }));
		await tick();
		assert.strictEqual(line(d).textContent, "No passkey was added — the prompt was closed.");
		d._primary.click();
		fail(Object.assign(new Error("add_expired"), { code: "add_expired", message: C.CEREMONY_EXPIRED_MESSAGE }));
		await tick();
		assert.strictEqual(line(d).textContent, C.CEREMONY_EXPIRED_MESSAGE, "the reason, inside the gate");
		assert.strictEqual(d._body.children.filter((n) => n === line(d)).length, 1, "one status line");
		assert.strictEqual(d.hidden, false, "the gate stays open");
	} finally { delete frappeObj.passkeys.headless; delete frappeObj.msgprint; }
});

test("desk remove and rename show their result as a toast", async () => {
	const seen = watchResults();
	frappeObj.passkeys.headless = { renameCredential: () => Promise.resolve({}) };
	frappeObj.passkeys.call = () => Promise.resolve({});
	frappeObj.warn = (title, body, proceed) => proceed();
	global.fetch = (url, opts) => String(url).includes(M.MANAGE_METHODS.list)
		? Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: ONE_CARD }) })
		: normalFetch(url, opts);
	frappeObj.boot = { passkeys: { enabled: true } };
	try {
		const root = fakeEl("div");
		root.classList = { add() {} };
		await frappeObj.passkeys.manage.renderCards(root, { root });
		Dialog.instances.length = 0;
		byClassName(root, "passkey-rename").click();
		Dialog.instances[0].opts.primary_action({ label: "Work phone" });
		await tick();
		byClassName(root, "passkey-delete").click();
		(Dialog.instances[1] || { opts: { primary_action() {} } }).opts.primary_action();
		await tick(); await tick();
		assert.deepStrictEqual(seen.alerts, [["Passkey renamed.", "green"], ["Passkey “Phone” removed.", "green"]]);
	} finally {
		seen.stop(); global.fetch = normalFetch;
		delete frappeObj.passkeys.headless; delete frappeObj.passkeys.call; delete frappeObj.warn; delete frappeObj.boot;
	}
});

test("desk toasts show a passkey's label as text, never as markup", async () => {
	const seen = watchResults();
	const label = "<img src=x onerror=alert(1)>";
	frappeObj.passkeys.call = () => Promise.resolve({});
	frappeObj.warn = (title, body, proceed) => proceed();
	global.fetch = (url, opts) => String(url).includes(M.MANAGE_METHODS.list)
		? Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: Object.assign({}, ONE_CARD, { credentials: [Object.assign({}, ONE_CARD.credentials[0], { label })] }) }) })
		: normalFetch(url, opts);
	frappeObj.boot = { passkeys: { enabled: true } };
	try {
		const root = fakeEl("div");
		root.classList = { add() {} };
		await frappeObj.passkeys.manage.renderCards(root, { root });
		Dialog.instances.length = 0;
		byClassName(root, "passkey-delete").click();
		(Dialog.instances[0] || { opts: { primary_action() {} } }).opts.primary_action();
		await tick(); await tick();
		assert.deepStrictEqual(seen.alerts, [["Passkey “&lt;img src=x onerror=alert(1)&gt;” removed.", "green"]]);
		assert.ok(!seen.alerts[0][0].includes("<img"), "no tag reaches show_alert's HTML");
		assert.strictEqual(seen.spoken(), "", "show_alert's own alert speaks it; the live region doesn't repeat it");
	} finally {
		seen.stop(); global.fetch = normalFetch;
		delete frappeObj.passkeys.call; delete frappeObj.warn; delete frappeObj.boot;
	}
});

test("desk rename, remove and passkey-only dialogs each offer Cancel; remove and turning passkey-only on use the red confirm", async () => {
	const warns = [];
	frappeObj.warn = (title, body, proceed, cta) => { warns.push({ title, cta }); };
	const two = { site_rp_id: "example.com", credentials: [ONE_CARD.credentials[0], { name: "WC-2", label: "Key", enabled: 1, stale: false, usable: true }] };
	let payload;
	global.fetch = (url, opts) => String(url).includes(M.MANAGE_METHODS.list)
		? Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: payload }) })
		: normalFetch(url, opts);
	frappeObj.boot = { passkeys: { enabled: true } };
	const render = async (passkeyOnly) => {
		payload = Object.assign({ passkey_only_login: passkeyOnly }, two);
		const root = fakeEl("div");
		root.classList = { add() {} };
		await frappeObj.passkeys.manage.renderCards(root, { root });
		return root;
	};
	const flip = (root) => { const toggle = byClassName(root, "passkey-only-toggle"); toggle.checked = !toggle.checked; toggle.dispatch("change"); };
	try {
		let root = await render(0);
		Dialog.instances.length = 0;
		byClassName(root, "passkey-rename").click();
		const rename = Dialog.instances.at(-1);
		assert.strictEqual(rename.opts.secondary_action_label, "Cancel");
		rename.opts.secondary_action();
		assert.strictEqual(rename.hidden, true, "Cancel closes the rename");
		byClassName(root, "passkey-delete").click();
		flip(root); // turn passkey-only sign-in on
		assert.strictEqual(Dialog.instances.length, 1, "remove and turning passkey-only on use frappe.warn, not a plain dialog");
		assert.deepStrictEqual(warns.map((w) => w.cta), [M.COPY.deleteConfirmCta, "Use passkeys only"]);
		root = await render(1);
		flip(root); // turn it off
		const off = Dialog.instances.at(-1);
		assert.notStrictEqual(off, rename);
		assert.strictEqual(off.opts.secondary_action_label, "Cancel");
		off.opts.secondary_action();
		assert.strictEqual(off.hidden, true, "Cancel closes the turn-off dialog");
	} finally { global.fetch = normalFetch; delete frappeObj.warn; delete frappeObj.boot; }
});

test("admin recovery: Exempt asks before it calls set_user_exemption, removing an exemption doesn't, and both buttons are secondary", async () => {
	const warns = [];
	let view;
	frappeObj.warn = (title, body, proceed, cta) => { warns.push({ title, body, proceed, cta }); };
	frappeObj.show_alert = () => {};
	global.fetch = (url, opts) => {
		fetchLog.push({ url: String(url), body: {} });
		return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: view }) });
	};
	const exemptions = () => fetchLog.filter((f) => f.url.includes("set_user_exemption")).length;
	frappeObj.boot = { passkeys: { enabled: true, enforcement: { enforcing: true } } };
	try {
		view = { exempt: false, in_scope: true, credential_count: 0, grace_used: 1, grace_total: 3, grace_remaining: 2 };
		fetchLog.length = 0;
		const admin = fakeEl("div");
		await userForm.renderEnforcementAdmin(admin, "user@example.com");
		const buttons = byClassName(admin, "passkey-enforcement-admin-actions").children;
		assert.ok(buttons.length === 2 && buttons.every((b) => b.className.includes("btn-default") && !b.className.includes("btn-primary")));
		buttons[0].click();
		assert.strictEqual(exemptions(), 0, "nothing changes before the confirm");
		assert.strictEqual(warns[0].title, "Stop requiring a passkey?");
		assert.strictEqual(warns[0].body, C.escapeHtml("user@example.com won't be asked to add a passkey until you remove this exemption. This is recorded in the Activity Log."));
		assert.strictEqual(warns[0].cta, "Stop requiring");
		warns[0].proceed();
		assert.strictEqual(exemptions(), 1);
		await tick();

		view = { exempt: true, in_scope: false, credential_count: 0, grace_used: 0, grace_total: 3, grace_remaining: 3 };
		const exempted = fakeEl("div");
		await userForm.renderEnforcementAdmin(exempted, "user@example.com");
		byClassName(exempted, "passkey-enforcement-admin-actions").children[0].click();
		assert.strictEqual(warns.length, 1, "removing an exemption asks nothing");
		assert.strictEqual(exemptions(), 2);
		await tick();
	} finally { global.fetch = normalFetch; delete frappeObj.warn; delete frappeObj.show_alert; delete frappeObj.boot; }
});

test("desk impersonation: another user's inventory and enforcement recovery offer no write controls", async () => {
	const view = { exempt: false, in_scope: true, credential_count: 0, grace_used: 1, grace_total: 3, grace_remaining: 2 };
	global.fetch = (url, opts) => {
		if (!String(url).includes("get_user_enforcement_admin")) return normalFetch(url, opts);
		return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: view }) });
	};
	frappeObj.db = {
		get_list: () => Promise.resolve([{ name: "WC-1", label: "Phone", enabled: 1 }]),
		get_value: () => Promise.resolve({ message: { name: "H1", passkey_only_login: 1 } }),
	};
	try {
		for (const impersonated of [false, true]) {
			frappeObj.boot = { passkeys: { enabled: true, impersonated, enforcement: { enforcing: true } } };
			const inventory = fakeEl("div");
			await userForm.renderInventory(inventory, "user@example.com");
			const admin = fakeEl("div");
			await userForm.renderEnforcementAdmin(admin, "user@example.com");
			assert.strictEqual(byClassName(inventory, "passkey-card").getAttribute("data-name"), "WC-1");
			assert.ok(byClassName(admin, "passkey-enforcement-admin-status"), "the read view stays");
			const controls = [byClassName(inventory, "passkey-admin-link"), findButton(admin, () => true),
				byClassName(inventory, "passkey-disable"), byClassName(inventory, "passkey-admin-passkey-only")];
			if (!impersonated) {
				assert.ok(controls.every(Boolean), "control: a System Manager can open the list and recover the user");
				continue;
			}
			assert.deepStrictEqual(controls, [null, null, null, null]);
		}
	} finally { global.fetch = normalFetch; delete frappeObj.db; delete frappeObj.boot; }
});

// Another user's record, for a System Manager: the cards from get_list, the handle from get_value.
function adminInventory(creds, handle) {
	const seen = { warns: [], sets: [], alerts: [] };
	frappeObj.warn = (title, body, proceed, cta) => { seen.warns.push({ title, body, proceed, cta }); };
	frappeObj.show_alert = (alert) => seen.alerts.push(alert);
	frappeObj.db = {
		get_list: () => Promise.resolve(creds),
		get_value: () => Promise.resolve({ message: handle }),
		set_value: (...args) => { seen.sets.push(args); return Promise.resolve({}); },
	};
	frappeObj.boot = { passkeys: { enabled: true } };
	seen.inventory = fakeEl("div");
	seen.render = () => userForm.renderInventory(seen.inventory, "user@example.com");
	return seen;
}
function dropAdminStubs() { delete frappeObj.warn; delete frappeObj.show_alert; delete frappeObj.db; delete frappeObj.boot; }

test("admin inventory: a passkey-only user gets 'Allow password sign-in again', which confirms and then clears the flag", async () => {
	const seen = adminInventory([{ name: "WC-1", label: "Phone", enabled: 1 }], { name: "H1", passkey_only_login: 1 });
	try {
		await seen.render();
		const row = byClassName(seen.inventory, "passkey-admin-passkey-only");
		assert.ok(findNode(row, (n) => n.textContent === "Passkey-only sign-in: On"));
		assert.ok(findNode(row, (n) => n.textContent === "user@example.com can sign in only with a passkey."));
		findButton(row, (b) => b.textContent === "Allow password sign-in again").click();
		assert.strictEqual(seen.sets.length, 0, "nothing changes before the confirm");
		assert.strictEqual(seen.warns[0].title, "Allow password sign-in again?");
		assert.match(seen.warns[0].body, /a lost-device story is also how attackers get an administrator to weaken an account/);
		// Site-wide Disable Username/Password Login, or an account without a password, still applies.
		assert.doesNotMatch(seen.warns[0].body, /will be able to sign in with their password/);
		assert.match(seen.warns[0].body, /where this site allows them/);
		assert.match(seen.warns[0].body, /This doesn&#39;t set a password\.|This doesn't set a password\./);
		assert.strictEqual(seen.warns[0].cta, "Allow password sign-in");
		seen.warns[0].proceed();
		assert.deepStrictEqual(seen.sets, [["WebAuthn User Handle", "H1", "passkey_only_login", 0]]);
		await tick();
		assert.deepStrictEqual(seen.alerts.map((a) => [a.message, a.indicator]), [["Passkey-only sign-in is off for user@example.com.", "green"]]);
		await tick(); // the re-render after the save
	} finally { dropAdminStubs(); }
});

test("admin inventory: an enabled card offers Disable, which confirms and unticks Enabled; a disabled card offers nothing", async () => {
	const seen = adminInventory([{ name: "WC-1", label: "Old <tablet>", enabled: 1 }, { name: "WC-2", label: "Key", enabled: 0 }], {});
	try {
		await seen.render();
		const cards = seen.inventory.children[0].children;
		assert.strictEqual(byClassName(cards[1], "passkey-disable"), null, "a disabled passkey has nothing to disable");
		assert.strictEqual(byClassName(seen.inventory, "passkey-admin-passkey-only"), null, "no row while passkey-only sign-in is off");
		assert.strictEqual(byClassName(cards[0], "passkey-rename"), null, "the admin card has no rename or remove");
		const disable = byClassName(cards[0], "passkey-disable");
		assert.strictEqual(disable.textContent, "Disable");
		// Several cards each have a Disable button: its name says which passkey, as text (not markup).
		assert.strictEqual(disable.getAttribute("aria-label"), "Disable passkey Old <tablet>");
		disable.click();
		assert.strictEqual(seen.sets.length, 0, "nothing changes before the confirm");
		assert.strictEqual(seen.warns[0].title, "Disable Old &lt;tablet&gt;?");
		assert.strictEqual(seen.warns[0].body, C.escapeHtml("It stops working for sign-in right away, and user@example.com is signed out everywhere. You can turn it back on later from the passkey's record."));
		assert.strictEqual(seen.warns[0].cta, "Disable passkey");
		seen.warns[0].proceed();
		assert.deepStrictEqual(seen.sets, [["WebAuthn Credential", "WC-1", "enabled", 0]]);
		assert.strictEqual(byClassName(seen.inventory, "passkey-admin-link").textContent, "Open all of this user's passkeys →");
		await tick(); // the re-render after the save
	} finally { dropAdminStubs(); }
});

test("desk inventory of another user asks for the backup flags its card labels need", async () => {
	const calls = [];
	frappeObj.db = {
		get_list: (doctype, args) => {
			calls.push({ doctype, fields: args.fields });
			return Promise.resolve([{ name: "WC-1", label: "Key", enabled: 1, backup_eligible: 0, backup_state: 0 }]);
		},
		get_value: () => Promise.resolve({ message: {} }),
	};
	frappeObj.boot = { passkeys: { enabled: true } };
	try {
		const inventory = fakeEl("div");
		await userForm.renderInventory(inventory, "user@example.com");
		const credentialCall = calls.find(c => c.doctype === "WebAuthn Credential");
		for (const field of ["backup_eligible", "backup_state"]) {
			assert.ok(credentialCall.fields.includes(field), `the inventory requests ${field}`);
		}
		assert.strictEqual(byClassName(inventory, "indicator-pill").textContent, M.COPY.deviceBoundBadge);
	} finally { delete frappeObj.db; delete frappeObj.boot; }
});

test("desk Signals use the response's rp_id, never boot, the page hostname or a legacy RP", async () => {
	const calls = [];
	window.PublicKeyCredential = { signalAllAcceptedCredentials: p => calls.push(p) };
	global.location = window.location = { hostname: "wrong.hostname" };
	frappeObj.container = { page: {} };
	try {
		for (const message of [null, { user_handle: "u", credential_ids: [] }, { rp_id: "current.test", user_handle: "u", credential_ids: [] }]) {
			global.fetch = () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message }) });
			frappeObj.boot = { passkeys: { enabled: true, rp_id: "wrong.legacy", site_rp_id: "wrong.boot" } };
			bootHooks[0]();
			await tick();
		}
		assert.deepStrictEqual(calls, [{ rpId: "current.test", userId: "u", allAcceptedCredentialIds: [] }]);
	} finally { global.fetch = normalFetch; delete window.PublicKeyCredential; delete frappeObj.boot; }
});

for (const site_rp_id of [null, "current.test"]) {
	test(`desk renders stale notices and Add visibility (${site_rp_id})`, async () => {
		const payload = { site_rp_id, credentials: [{ name: "old", rp_id: "old.test", enabled: 1, stale: true, usable: false }] };
		global.fetch = () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ message: payload }) });
		frappeObj.boot = { passkeys: {} };
		const root = fakeEl("div"); root.classList = { add() {} };
		try {
			await frappeObj.passkeys.manage.renderCards(root, { root });
			assert.ok(byClassName(root, "passkey-card-stale"));
			assert.ok(findNode(root, n => n.textContent === M.COPY[site_rp_id ? "staleNudgeBody" : "siteOffNotice"]));
			assert.strictEqual(!!findButton(root, n => n.textContent === M.COPY.staleNudgeCta), !!site_rp_id);
			assert.strictEqual(byClassName(root, "passkey-only-toggle").disabled, true);
		} finally { global.fetch = normalFetch; delete frappeObj.boot; }
	});
}
