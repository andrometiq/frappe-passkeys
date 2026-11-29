// The card DOM the desk and portal share (passkey_manage_common: cardList, emptyState,
// passkeyOnlyRow, createEnrollmentEvents). A hand-rolled DOM, no jsdom; its own process.
//
//   node --test passkeys/tests/js

const test = require("node:test");
const assert = require("node:assert");
const C = require("../../public/js/passkey_common.bundle.js");
const M = require("../../public/js/passkey_manage_common.bundle.js");

function fakeEl(tag) {
	const node = {
		tagName: String(tag).toUpperCase(), className: "", textContent: "", innerHTML: "",
		_attrs: {}, _listeners: {}, children: [],
		setAttribute(k, v) { node._attrs[k] = v; },
		getAttribute(k) { return node._attrs[k]; },
		appendChild(c) { node.children.push(c); return c; },
		addEventListener(type, fn) { (node._listeners[type] = node._listeners[type] || []).push(fn); },
		dispatch(type) { (node._listeners[type] || []).forEach((fn) => fn({})); },
	};
	return node;
}
function find(root, pred) {
	if (pred(root)) return root;
	for (const c of root.children) { const f = find(c, pred); if (f) return f; }
	return null;
}
const byClass = (root, cls) => find(root, (n) => n.className.split(" ").includes(cls));

global.document = { createElement: fakeEl, getElementById: () => null };
global.window = { frappe: { passkeys_common: C } };

test("cardList: one labelled list item per credential; actions only when asked for", () => {
	const creds = [
		{ name: "WC-1", label: "Phone", backup_state: 1, enabled: 1, creation: "2026-01-01" },
		{ name: "WC-2", label: "Key", enabled: 0, flagged: 1 },
	];
	const renamed = [];
	const list = M.cardList(creds, {}, (vm) => ({ onRename: () => renamed.push(vm.name), onDelete() {} }));
	assert.strictEqual(list.tagName, "UL");
	assert.strictEqual(list.getAttribute("role"), "list");
	assert.deepStrictEqual(list.children.map((li) => li.getAttribute("data-name")), ["WC-1", "WC-2"]);
	const synced = byClass(list.children[0], "indicator-pill");
	assert.strictEqual(synced.textContent, M.COPY.syncedBadge);
	assert.ok(synced.className.includes("green"));
	assert.ok(list.children[1].className.includes("passkey-card-disabled"));
	const flagged = find(list.children[1], (n) => (n.className || "").includes("alert-danger"));
	assert.strictEqual(flagged.getAttribute("role"), "alert");
	assert.strictEqual(
		flagged.textContent,
		"This passkey was flagged: it may have been copied. If you don't recognize a recent sign-in, remove it."
	);
	assert.ok(byClass(list.children[1], "gray"), "a disabled credential carries the gray pill");

	const rename = byClass(list.children[0], "passkey-rename");
	assert.strictEqual(rename.getAttribute("aria-label"), "Rename passkey Phone", "icon-only action has an accessible name");
	rename.dispatch("click");
	assert.deepStrictEqual(renamed, ["WC-1"]);

	const readOnly = M.cardList(creds, {}, () => null);
	assert.strictEqual(byClass(readOnly, "passkey-card-actions"), null, "a read-only list has no actions");
	assert.strictEqual(
		byClass(readOnly.children[1], "alert-danger").textContent,
		"This passkey was flagged: it may have been copied.",
		"a read-only card offers no remove, so it doesn't ask for one"
	);
});

test("cardList: backup pills are calm and translated; no pill without a true claim", () => {
	const creds = [
		{ name: "WC-1", label: "Phone", backup_state: 1, backup_eligible: 1, enabled: 1 },
		{ name: "WC-2", label: "Key", backup_state: 0, backup_eligible: 0, enabled: 1 },
		{ name: "WC-3", label: "Laptop", backup_state: 0, backup_eligible: 1, enabled: 1, aaguid: M.ZERO_AAGUID },
		{ name: "WC-4", label: "Mac", provider: "iCloud Keychain", enabled: 1 },
	];
	global.window.__ = (s) => "~" + s;
	try {
		const list = M.cardList(creds, {}, () => null);
		const pills = list.children.map((li) => byClass(li, "indicator-pill"));
		assert.strictEqual(pills[0].textContent, "~" + M.COPY.syncedBadge);
		assert.strictEqual(pills[0].getAttribute("title"), "~" + M.COPY.syncedHint);
		assert.strictEqual(pills[1].textContent, "~Saved on one device only");
		assert.strictEqual(byClass(list.children[2], "passkey-card-provider"), null, "an unknown provider is left out, not named Unknown");
		assert.strictEqual(byClass(list.children[3], "passkey-card-provider").textContent, "iCloud Keychain");
		assert.strictEqual(pills[1].getAttribute("title"), "~" + M.COPY.deviceBoundHint);
		assert.strictEqual(pills[2], null, "backup-eligible but not backed up: neither label is true");
		for (const pill of pills.slice(0, 2)) {
			assert.ok(!/\b(red|orange|yellow)\b/.test(pill.className), "no warning colour: " + pill.className);
		}
	} finally {
		delete global.window.__;
	}
});

test("emptyState: the add call to action", () => {
	let added = 0;
	const empty = M.emptyState(() => { added += 1; });
	assert.ok(empty.className.includes("text-muted") && empty.className.includes("text-center"));
	const cta = byClass(empty, "btn-primary");
	assert.strictEqual(cta.textContent, M.COPY.addButton);
	cta.dispatch("click");
	assert.strictEqual(added, 1);
});

test("impersonatedView: the cards read-only, with no add, rename, remove or switch", () => {
	const view = M.impersonatedView([{ name: "WC-1", label: "Phone", enabled: 1 }], {});
	assert.strictEqual(byClass(view, "passkey-impersonated-notice").textContent, M.COPY.impersonatedNotice);
	assert.strictEqual(byClass(view, "passkey-card").getAttribute("data-name"), "WC-1");
	assert.strictEqual(byClass(view, "passkey-card-actions"), null);
	assert.strictEqual(find(view, (n) => n.tagName === "BUTTON" || n.tagName === "INPUT"), null);

	const empty = M.impersonatedView([], {});
	assert.ok(find(empty, (n) => n.textContent === M.COPY.impersonatedEmpty));
	assert.strictEqual(find(empty, (n) => n.tagName === "BUTTON"), null, "no add call to action");
});

test("passkeyOnlyRow: snaps back and asks; needs two usable passkeys to turn on", () => {
	const requests = [];
	const two = { credentials: [{ enabled: 1, usable: true }, { enabled: 1, usable: true }], passkey_only_login: 0 };
	const row = M.passkeyOnlyRow(two, (d) => requests.push(d));
	const toggle = byClass(row, "passkey-only-toggle");
	assert.strictEqual(byClass(row, "passkey-only-label").textContent, "Passkey-only sign-in");
	assert.strictEqual(toggle.getAttribute("aria-label"), "Passkey-only sign-in");
	assert.strictEqual(toggle.getAttribute("role"), "switch");
	assert.strictEqual(toggle.disabled, undefined);
	toggle.checked = true;
	toggle.dispatch("change");
	assert.strictEqual(toggle.checked, false, "never flips before the server confirms");
	assert.deepStrictEqual(requests, [true]);

	const one = { credentials: [{ enabled: 1, usable: true }, { enabled: 0, usable: false }], passkey_only_login: 0 };
	assert.strictEqual(byClass(M.passkeyOnlyRow(one, () => {}), "passkey-only-toggle").disabled, true);
	const on = { credentials: [{ enabled: 1, usable: true }], passkey_only_login: 1 };
	assert.strictEqual(byClass(M.passkeyOnlyRow(on, () => {}), "passkey-only-toggle").disabled, undefined, "turning it off is always allowed");
});

test("passkeyOnlyRow: Administrator with one passkey reads both why it's off and that it doesn't apply", () => {
	const admin = { credentials: [{ enabled: 1, usable: true }], passkey_only_login: 0, passkey_only_applies: false };
	const main = byClass(M.passkeyOnlyRow(admin, () => {}), "passkey-only-main");
	const help = main.children.filter((n) => n.className === "passkey-only-help").map((n) => n.textContent);
	assert.deepStrictEqual(help, [M.COPY.passkeyOnlyNeedsTwo, M.COPY.passkeyOnlyAdministrator]);
});

test("createEnrollmentEvents: one defer per verdict, one incapable report per browser session", async () => {
	const posts = [];
	const post = (method, body) => {
		posts.push([method, body.event]);
		return Promise.resolve({ ok: true });
	};
	const stored = {};
	global.window.sessionStorage = {
		getItem: (key) => (key in stored ? stored[key] : null),
		setItem: (key, value) => { stored[key] = String(value); },
		removeItem: (key) => { delete stored[key]; },
	};
	try {
		const events = M.createEnrollmentEvents(post);
		const boot = { enforcement: { policy: "Enforce" } };
		await events.recordEnforcementDefer(boot, { graceRemaining: 2 });
		await events.recordEnforcementDefer(boot, { graceRemaining: 2 });
		await events.reportIncapableOnce();
		await events.reportIncapableOnce();
		// The portal prompt comes back on every page: the next page load shares the session.
		await M.createEnrollmentEvents(post).reportIncapableOnce();
	} finally {
		delete global.window.sessionStorage;
	}
	assert.deepStrictEqual(posts, [
		[M.MANAGE_METHODS.recordEnforcement, M.ENFORCE_EVENTS.DEFER],
		[M.MANAGE_METHODS.recordEnforcement, M.ENFORCE_EVENTS.INCAPABLE],
	]);

	const offline = M.createEnrollmentEvents(() => Promise.reject(new Error("offline")));
	assert.strictEqual(await offline.recordNudge(M.NUDGE_EVENTS.SHOWN), null, "recordNudge never rejects");
});

test("createEnrollmentEvents: a policy change or a new day reports an incapable device again in the tab", async () => {
	const posts = [];
	const post = (method, body) => {
		posts.push(body.event);
		return Promise.resolve({ ok: true });
	};
	const stored = {};
	global.window.sessionStorage = {
		getItem: (key) => (key in stored ? stored[key] : null),
		setItem: (key, value) => { stored[key] = String(value); },
		removeItem: (key) => { delete stored[key]; },
	};
	const RealDate = global.Date;
	let today = "2026-11-29T10:00:00Z";
	global.Date = class extends RealDate {
		constructor(...args) { super(...(args.length ? args : [today])); }
	};
	try {
		const degrade = { enforcement: { incapable_policy: "degrade" } };
		const block = { enforcement: { incapable_policy: "block_notify" } };
		await M.createEnrollmentEvents(post).reportIncapableOnce(degrade);
		await M.createEnrollmentEvents(post).reportIncapableOnce(degrade);
		assert.strictEqual(posts.length, 1, "once per day and policy in a tab");
		await M.createEnrollmentEvents(post).reportIncapableOnce(block);
		assert.strictEqual(posts.length, 2, "Block + Notify Admin after Degrade reports again, so the admins are emailed");
		await M.createEnrollmentEvents(post).reportIncapableOnce(block);
		assert.strictEqual(posts.length, 2);
		today = "2026-11-30T10:00:00Z";
		await M.createEnrollmentEvents(post).reportIncapableOnce(block);
		assert.strictEqual(posts.length, 3, "a tab kept open reports again the next day");
	} finally {
		global.Date = RealDate;
		delete global.window.sessionStorage;
	}
	assert.deepStrictEqual([...new Set(posts)], [M.ENFORCE_EVENTS.INCAPABLE]);
});

test("stale cards keep actions and flagged warning; disabled current-RP has no stale note", () => {
	const rows = [
		{ name: "current", rp_id: "example.com", enabled: 0, stale: false, usable: false },
		{ name: "old", rp_id: "old.test", enabled: 0, stale: true, usable: false, flagged: 1 },
	];
	const list = M.cardList(rows, {}, () => ({ onRename() {}, onDelete() {} }));
	assert.strictEqual(byClass(list.children[0], "passkey-card-stale"), null);
	assert.strictEqual(byClass(list.children[0], "passkey-stale-note"), null);
	assert.ok(byClass(list.children[0], "gray"));
	assert.ok(byClass(list.children[1], "passkey-card-stale"));
	assert.strictEqual(byClass(list.children[1], "passkey-stale-note").textContent, "Made for old.test, doesn't work on this site");
	assert.ok(byClass(list.children[1], "alert-danger"));
	assert.ok(byClass(list.children[1], "passkey-delete"));
});

test("enrollment prompt shows stale-only CTA, hides Add when off even for empty inventory", () => {
	let adds = 0;
	const payload = { site_rp_id: "new.test", credentials: [{ stale: true, usable: false }] };
	const notice = M.enrollmentPrompt(payload, () => adds++);
	assert.ok(byClass(notice, "alert-info"));
	assert.ok(find(notice, n => n.textContent === M.COPY.staleNudgeBody));
	const add = find(notice, n => n.tagName === "BUTTON");
	assert.strictEqual(add.textContent, "Add a passkey for this site");
	add.dispatch("click");
	assert.strictEqual(adds, 1);
	for (const credentials of [[], payload.credentials]) {
		const off = M.enrollmentPrompt({ site_rp_id: null, credentials }, () => adds++);
		assert.ok(find(off, n => n.textContent === M.COPY.siteOffNotice));
		assert.strictEqual(find(off, n => n.tagName === "BUTTON"), null);
	}
});

test("passwordless switch counts usable rows, never stale or disabled rows", () => {
	const payload = { site_rp_id: "new.test", credentials: [
		{ enabled: 1, usable: true, stale: false },
		{ enabled: 1, usable: false, stale: true },
		{ enabled: 0, usable: false, stale: false },
	] };
	assert.strictEqual(byClass(M.passkeyOnlyRow(payload, () => {}), "passkey-only-toggle").disabled, true);
	payload.credentials.push({ enabled: 1, usable: true, stale: false });
	assert.strictEqual(byClass(M.passkeyOnlyRow(payload, () => {}), "passkey-only-toggle").disabled, undefined);
});
