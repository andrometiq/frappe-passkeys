const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const C = require("../../public/js/passkey_common.bundle.js");
const M = require("../../public/js/passkey_manage_common.bundle.js");
const impact = { stop: { passkeys: 3, users: 2 }, start: { passkeys: 4, users: 1 }, new_rp_id: "new.example", new_off: false };
function harness() {
	const calls = [], warns = [], notices = [];
	let handlers, dialog;
	const context = { window: {}, __: (text, args = []) => text.replace(/\{(\d+)\}/g, (_, i) => args[i]),
		frappe: { passkeys_common: C, passkeys_manage_common: M, call: o => calls.push(o),
			show_alert: o => notices.push(o),
			ui: { form: { on: (_, value) => { handlers = value; } }, Dialog: function (options) {
				dialog = { options, show() {}, hide() {}, get_primary_btn() {} }; return dialog;
			} },
			warn: (...args) => { const d = { $wrapper: { on: (_, fn) => { d.hide = fn; } } }; warns.push({ args, d }); return d; } } };
	vm.createContext(context);
	vm.runInContext(fs.readFileSync(require.resolve("../../public/js/passkey_settings.js"), "utf8"), context);
	context.paintBanners = () => {};
	const frm = { doc: { passkey_rp_id: "new.example", passkey_origins: "https://new.example" }, _passkey_rpid_saved: "old.example",
		set_value: (field, value) => { frm.doc[field] = value; }, scroll_to_field: value => { frm.scrolled = value; } };
	frm._passkey_rp_saved = context.rpCandidate(frm);
	return { context, frm, calls, warns, notices, handlers, get dialog() { return dialog; } };
}
test("RP confirmation waits for server counts, escapes values, and acknowledges only the previewed inputs", () => {
	const h = harness();
	h.context.confirmRpIdChange(h.frm);
	assert.equal(h.warns.length, 0);
	assert.equal(h.calls[0].args.rp_id, "new.example");
	assert.equal(h.calls[0].args.passkey_origins, "https://new.example");
	h.calls[0].callback({ message: { ...impact, new_rp_id: "<img>" } });
	assert.match(h.warns[0].args[1], /3 passkey\(s\) of 2 user\(s\) will stop/);
	assert.match(h.warns[0].args[1], /4 passkey\(s\) of 1 user\(s\) made for &lt;img&gt; will work again/);
	h.warns[0].args[2](); h.warns[0].d.hide();
	assert.equal(h.context.rpIdChangeUnconfirmed(h.frm), false);
	h.frm.doc.passkey_origins = "https://other.new.example";
	assert.equal(h.context.rpIdChangeUnconfirmed(h.frm), true);
});
test("confirming a change raised by Save finishes the save; one raised by leaving the field does not save", () => {
	const h = harness();
	let saves = 0;
	h.frm.save = () => { saves += 1; };
	h.context.confirmRpIdChange(h.frm);
	h.calls[0].callback({ message: impact });
	h.warns[0].args[2](); h.warns[0].d.hide();
	assert.equal(saves, 0);
	h.frm.doc.passkey_origins = "https://other.new.example";
	h.handlers.validate(h.frm);
	assert.equal(h.context.frappe.validated, false);
	h.calls[1].callback({ message: impact });
	h.warns[1].args[2](); h.warns[1].d.hide();
	assert.equal(saves, 1);
	assert.equal(h.context.rpIdChangeUnconfirmed(h.frm), false);
});
test("typing an RP ID and clicking Save: the blur's dialog finishes the save; Cancel does not", async () => {
	for (const confirm of [true, false]) {
		const h = harness();
		let saves = 0;
		h.frm.save = () => { saves += 1; };
		h.context.confirmRpIdChange(h.frm); // Save's mousedown blurs the field first
		h.context.frappe.validated = true;
		h.handlers.validate(h.frm); // then the click's save, while the blur's impact call is in flight
		assert.equal(h.context.frappe.validated, false);
		assert.equal(h.calls.length, 1, "one dialog, not two");
		h.calls[0].callback({ message: impact });
		if (confirm) h.warns[0].args[2]();
		h.warns[0].d.hide();
		assert.equal(saves, confirm ? 1 : 0);
		assert.equal(h.frm._passkey_rpid_save_after, false, "the save request ends with the dialog");
	}
});
test("late impact responses cannot confirm a newer candidate; cancellation restores the saved RP", () => {
	const h = harness();
	h.context.confirmRpIdChange(h.frm);
	h.frm.doc.passkey_rp_id = "other.example";
	h.calls[0].callback({ message: impact });
	assert.equal(h.warns.length, 0);
	h.context.confirmRpIdChange(h.frm);
	h.calls[1].callback({ message: impact });
	h.warns[0].d.hide();
	assert.equal(h.frm.doc.passkey_rp_id, "old.example");
});
test("invalid candidates produce a field error and no confirmation or acknowledgement", () => {
	const h = harness();
	h.context.confirmRpIdChange(h.frm);
	h.calls[0].error({ responseJSON: { exc_type: "ValidationError", _server_messages: JSON.stringify([JSON.stringify({ message: "Invalid origin" })]) } });
	assert.equal(h.frm._passkey_rpid_error, "Invalid origin");
	assert.equal(h.warns.length, 0);
	assert.equal(h.context.rpIdChangeUnconfirmed(h.frm), true);
});
test("the field error shows an escaped server message as the text the server echoed", () => {
	const h = harness();
	h.context.confirmRpIdChange(h.frm);
	const message = "Invalid passkey origin https://a&lt;b&gt;&amp;lt;&quot;&apos;.example.com: …";
	h.calls[0].error({ responseJSON: { exc_type: "ValidationError", _server_messages: JSON.stringify([JSON.stringify({ message })]) } });
	assert.equal(h.frm._passkey_rpid_error, "Invalid passkey origin https://a<b>&lt;\"'.example.com: …");
});
test("an RP ID that leaves the site out says passkeys can't be turned on, and a change no passkey depends on doesn't say passkeys stop working", () => {
	const none = { passkeys: 0, users: 0 };
	const confirmWith = (frmChanges, message, v16) => {
		const h = harness();
		if (v16) h.context.frappe.ui.button = { dress() {} }; // v16's footer buttons escape their own label
		Object.assign(h.frm, frmChanges);
		h.context.confirmRpIdChange(h.frm);
		h.calls[0].callback({ message });
		return h.warns[0].args;
	};
	const [title, body, , cta] = confirmWith({ _passkey_server_site_origin: "https://erp.example.com" }, { ...impact, stop: none, start: none, new_off: true });
	assert.equal(title, "Passkeys won't work with this domain");
	assert.equal(body, C.escapeHtml("This site is at erp.example.com, which isn't part of new.example, so passkeys can't be turned on with this setting. Leave the field blank to use the site's own address."));
	assert.equal(cta, "Use new.example anyway");
	// No host_name: the site isn't outside the RP ID, the RP ID just has no web origin yet.
	const [offTitle, offBody] = confirmWith({}, { ...impact, stop: none, start: none, new_off: true });
	assert.equal(offTitle, "Change the RP ID?");
	assert.doesNotMatch(offBody, /invalidates/);
	assert.match(offBody, /Passkeys would be off on this site with this RP ID/);
	const [zeroTitle, zeroBody, , zeroCta] = confirmWith({ _passkey_server_site_origin: "https://new.example" }, { ...impact, stop: none });
	assert.equal(zeroTitle, "Change the RP ID?");
	assert.match(zeroBody, /^No one has a passkey for the current RP ID yet, so nothing stops working now\./);
	assert.match(zeroBody, /4 passkey\(s\) of 1 user\(s\) made for new.example will work again/);
	assert.equal(zeroCta, "Change it");
	const [, , , markupCta] = confirmWith({ _passkey_server_site_origin: "https://erp.example.com", doc: { passkey_rp_id: "<b>x", passkey_origins: "" } }, { ...impact, stop: none, start: none, new_off: true });
	assert.equal(markupCta, "Use &lt;b&gt;x anyway", "v15 sets the button label with .html(), so the typed value is escaped");
	const [, , , v16Cta] = confirmWith({ _passkey_server_site_origin: "https://erp.example.com", doc: { passkey_rp_id: "<b>x", passkey_origins: "" } }, { ...impact, stop: none, start: none, new_off: true }, true);
	assert.equal(v16Cta, "Use <b>x anyway", "v16 escapes the label itself, so it is passed as text: escaped once");
	const [, stopBody, , stopCta] = confirmWith({}, impact);
	assert.match(stopBody, /invalidates every existing passkey/);
	assert.equal(stopCta, "Yes, change it");
});
test("suggestion is consumed once and fills and scrolls without saving", async () => {
	const h = harness();
	const storage = new Map([["passkeys:suggest_rp_id", "suggested.example"]]);
	h.context.window.sessionStorage = { getItem: k => storage.get(k), removeItem: k => storage.delete(k) };
	h.context.pickupRpSuggestion(h.frm);
	await Promise.resolve();
	assert.equal(h.frm.doc.passkey_rp_id, "suggested.example");
	assert.equal(h.frm.scrolled, "passkey_rp_id");
	assert.equal(storage.size, 0);
	h.frm.doc.passkey_rp_id = "typed.example";
	h.context.pickupRpSuggestion(h.frm);
	assert.equal(h.frm.doc.passkey_rp_id, "typed.example");
	assert.equal(h.calls.length, 0);
});
test("bulk action confirms removable count and sends saved site RP, then refreshes", () => {
	const h = harness();
	h.context.removeStalePasskeys(h.frm, { site_rp_id: "saved.example", passkeys: 8, removable: 6 });
	assert.match(h.dialog.options.fields[0].options, /Remove 6 passkey/);
	assert.match(h.dialog.options.fields[0].options, /saved.example/);
	assert.match(h.dialog.options.fields[0].options, /Flagged passkeys are kept for review/);
	assert.equal(h.calls.length, 0);
	h.dialog.options.primary_action();
	assert.equal(h.calls[0].args.site_rp_id, "saved.example");
	h.calls[0].callback({ message: { removed: 6 } });
	assert.equal(h.notices[0].message, "Removed 6 passkey(s).");
	assert.ok(h.calls[1].method.endsWith(".get_settings_context"));
});
function element(tag) {
	return { tag, className: "", textContent: "", children: [], style: {}, attrs: {},
		setAttribute(k, v) { this.attrs[k] = v; }, appendChild(child) { this.children.push(child); },
		get innerHTML() { return this.children.map(child => `<${child.tag || "text"} class="${child.className || ""}">${child.textContent || ""}${child.innerHTML || ""}</${child.tag || "text"}>`).join(""); } };
}
test("the resolved panel shows what the server uses for the saved RP fields, and the typed ones while they are edited", () => {
	const h = harness();
	h.context.window.location = { hostname: "erp.example", origin: "https://erp.example" };
	h.context.frappe.boot = {};
	h.frm.doc.passkey_rp_id = "Bücher.example";
	h.frm._passkey_rp_saved = h.context.rpCandidate(h.frm);
	h.context.fetchResolvedRpId(h.frm);
	h.calls[0].callback({ message: { rp_id: "xn--bcher-kva.example", origins: ["https://xn--bcher-kva.example"] } });
	let ctx = h.context.buildContext(h.frm);
	assert.equal(ctx.resolvedRpId, "xn--bcher-kva.example");
	assert.deepEqual([...ctx.resolvedOrigins], ["https://xn--bcher-kva.example"]);
	h.frm.doc.passkey_origins = "https://other.example";
	ctx = h.context.buildContext(h.frm);
	assert.equal(ctx.resolvedRpId, "bücher.example");
	assert.deepEqual([...ctx.resolvedOrigins], ["https://other.example"]);
});
test("an edit made before the server's answer lands keeps the typed values: the answer is for the saved fields", () => {
	const h = harness();
	h.context.window.location = { hostname: "erp.example", origin: "https://erp.example" };
	h.context.frappe.boot = {};
	h.frm._passkey_rp_saved = h.context.rpCandidate(h.frm);
	h.context.fetchResolvedRpId(h.frm);
	h.frm.doc.passkey_origins = "https://typed.new.example";
	h.calls[0].callback({ message: { rp_id: "new.example", origins: ["https://new.example"] } });
	let ctx = h.context.buildContext(h.frm);
	assert.deepEqual([...ctx.resolvedOrigins], ["https://typed.new.example"]);
	h.frm.doc.passkey_origins = "https://new.example"; // back to the saved value
	ctx = h.context.buildContext(h.frm);
	assert.deepEqual([...ctx.resolvedOrigins], ["https://new.example"]);
});
test("a saved RP ID the server refuses resolves to nothing, so the form says so", () => {
	const h = harness();
	h.context.window.location = { hostname: "erp.example", origin: "https://erp.example" };
	h.context.frappe.boot = {};
	h.frm.doc.passkey_rp_id = "10.0.0.5";
	h.frm._passkey_rp_saved = h.context.rpCandidate(h.frm);
	h.context.fetchResolvedRpId(h.frm);
	h.calls[0].callback({ message: { rp_id: null, origins: [] } });
	const ctx = h.context.buildContext(h.frm);
	assert.equal(ctx.resolvedRpId, null);
	assert.ok(M.settingsBanners({ login_with_passkey: 1 }, ctx).some((banner) => banner.key === M.COPY.rpIdUnresolved));
});
test("resolved field shows stale counts and removable action only when eligible, plus accessible validation", () => {
	const h = harness();
	let html, clicked;
	const attrs = {};
	h.context.document = { createElement: element, createTextNode: text => ({ textContent: text }) };
	h.frm.fields_dict = { passkey_rp_id: { $input: { attr: (k, v) => { attrs[k] = v; } } } };
	h.frm.get_field = () => ({ html: value => { html = value; }, $wrapper: { find: () => ({ on: (_, callback) => { clicked = callback; } }) } });
	const stale = { site_rp_id: "new.example", passkeys: 3, users: 2, removable: 1 };
	h.frm._passkey_settings_context = { stale_passkeys: stale };
	h.frm._passkey_rpid_error = "Invalid origin";
	h.frm._passkey_rpid_error_candidate = h.context.rpCandidate(h.frm);
	h.context.paintResolvedConfig(h.frm, { resolvedRpId: "new.example", resolvedOrigins: [] });
	assert.match(html, /3 passkey\(s\) of 2 user\(s\) were made for another RP ID/);
	assert.match(html, /Remove stale passkeys/);
	assert.match(html, /Invalid origin/);
	assert.equal(attrs["aria-invalid"], "true");
	clicked();
	assert.match(h.dialog.options.fields[0].options, /Remove 1 passkey/);
	h.context.frappe.boot = { passkeys: { impersonated: true } };
	h.context.paintResolvedConfig(h.frm, { resolvedRpId: "new.example", resolvedOrigins: [] });
	assert.doesNotMatch(html, /Remove stale passkeys/);
	h.context.frappe.boot.passkeys.impersonated = false;
	stale.removable = 0;
	h.frm.doc.passkey_rp_id = "edited.example";
	h.context.paintResolvedConfig(h.frm, { resolvedRpId: "edited.example", resolvedOrigins: [] });
	assert.doesNotMatch(html, /Remove stale passkeys|Invalid origin/);
	assert.equal(attrs["aria-invalid"], "false");
	h.frm._passkey_settings_context.stale_passkeys = null;
	h.context.paintResolvedConfig(h.frm, { resolvedRpId: "edited.example", resolvedOrigins: [] });
	assert.doesNotMatch(html, /were made for another RP ID/);
});

for (const field of ["passkey_rp_id", "passkey_origins", "passkey_app_origins"]) {
	test(`bulk removal is disabled for unsaved ${field} and rechecked on confirmation`, () => {
		const h = harness();
		const nodes = [];
		h.context.document = { createElement: tag => { const node = element(tag); nodes.push(node); return node; },
			createTextNode: text => ({ textContent: text }) };
		h.frm.fields_dict = {};
		let html, clicked;
		h.frm.get_field = () => ({ html: value => { html = value; },
			$wrapper: { find: () => ({ on: (_, callback) => { clicked = callback; } }) } });
		const stale = { site_rp_id: "new.example", passkeys: 3, users: 2, removable: 1 };
		h.frm._passkey_settings_context = { stale_passkeys: stale };
		h.context.removeStalePasskeys(h.frm, stale);
		const confirmation = h.dialog;
		h.frm.doc[field] = "unsaved.example";
		h.context.paintResolvedConfig(h.frm, { resolvedRpId: "unsaved.example", resolvedOrigins: [] });
		assert.equal(nodes.find(node => node.tag === "button").disabled, true);
		assert.match(html, /Save the RP ID change first\./);
		clicked();
		assert.equal(h.dialog, confirmation);
		confirmation.options.primary_action();
		assert.equal(h.calls.length, 0);
	});
}

test("the posture card stays hidden while no mode is on, and shows once one is", () => {
	const h = harness();
	const rendered = [];
	h.context.renderPosture = (_frm, nodes) => rendered.push(nodes);
	h.context.postureNoticeCard = text => "notice: " + text;
	h.context.postureNodes = report => "card: " + report.headline.text;
	const off = { verdict: { headline: "Passkeys are not an active login factor on this site.", tone: "info" },
		rows: [{ code: "no_mode", severity: "info" }] };
	const degraded = { verdict: { headline: "Could not be fully determined.", tone: "high" }, rows: off.rows };
	const on = { verdict: { headline: "Passkeys protect sign-in.", tone: "good" }, rows: [] };
	h.frm.doc.login_with_passkey = 0;
	h.frm.doc.passkey_as_second_factor = 0;
	h.context.fetchSecurityPosture(h.frm);
	h.calls[0].callback({ message: off });
	h.context.fetchSecurityPosture(h.frm);
	h.calls[1].callback({ message: degraded });
	// The empty lists come from the script's own realm, so compare them as JSON.
	assert.equal(JSON.stringify(rendered), JSON.stringify([[], [], [], "card: Could not be fully determined."]));
	rendered.length = 0;
	h.frm.doc.login_with_passkey = 1;
	h.context.fetchSecurityPosture(h.frm);
	h.calls[2].callback({ message: on });
	assert.deepEqual(rendered, ["notice: Checking your security posture…", "card: Passkeys protect sign-in."]);
	// A failed load says so only when a mode is on; with none on, still no card.
	rendered.length = 0;
	h.context.renderPostureFailure = () => rendered.push("failure");
	h.context.fetchSecurityPosture(h.frm);
	h.calls[3].error({});
	h.frm.doc.login_with_passkey = 0;
	h.context.fetchSecurityPosture(h.frm);
	h.calls[4].error({});
	assert.equal(JSON.stringify(rendered), JSON.stringify(["notice: Checking your security posture…", "failure", []]));
});

test("without the app's scripts the form says what to do and Save is refused, never a TypeError", () => {
	let handlers, intro;
	const thrown = [];
	const context = { window: {}, __: text => text,
		frappe: { ui: { form: { on: (_, value) => { handlers = value; } } },
			throw: message => { thrown.push(message); throw new Error(message); } } };
	vm.createContext(context);
	vm.runInContext(fs.readFileSync(require.resolve("../../public/js/passkey_settings.js"), "utf8"), context);
	const frm = { doc: { login_with_passkey: 1 }, set_intro: (text, color) => { intro = [text, color]; } };
	handlers.refresh(frm);
	assert.equal(intro[1], "red");
	assert.match(intro[0], /didn't load in this browser/);
	assert.match(intro[0], /bench build --app passkeys/);
	assert.match(intro[0], /Frappe Cloud/);
	handlers.login_with_passkey(frm); // a field change only repaints; it must not throw either
	handlers.after_save(frm);
	assert.throws(() => handlers.validate(frm), /didn't load in this browser/);
	assert.equal(thrown.length, 1);
	// Turning passkeys off must always save.
	frm.doc.login_with_passkey = 0;
	frm.doc.passkey_as_second_factor = 0;
	handlers.validate(frm);
	assert.equal(thrown.length, 1);
});
test("the User form's passkeys section stays hidden, without an error, when the app's files didn't load", () => {
	let handlers;
	const shown = [];
	const context = { window: {}, document: {}, __: text => text,
		frappe: { ui: { form: { on: (_, value) => { handlers = value; } } }, boot: {}, session: { user: "a@example.com" } } };
	vm.createContext(context);
	vm.runInContext(fs.readFileSync(require.resolve("../../public/js/user_passkeys.js"), "utf8"), context);
	const frm = { doc: { name: "a@example.com" }, is_new: () => false, fields_dict: { passkeys_html: {} },
		toggle_display: (field, value) => shown.push([field, value]), refresh_field: () => {} };
	handlers.refresh(frm);
	assert.deepEqual(shown, [["passkeys_html", false]]);
});
test("the User form's passkeys script runs after another User script that ends without a semicolon", () => {
	// Frappe joins core's user.js and every app's User script into one function body.
	let handlers;
	const context = { window: {}, document: {}, __: text => text,
		frappe: { ui: { form: { on: (_, value) => { handlers = value; } } }, boot: {}, session: { user: "a@example.com" } } };
	vm.createContext(context);
	const before = 'frappe.ui.form.on("User", {})\n'; // returns undefined
	vm.runInContext(before + fs.readFileSync(require.resolve("../../public/js/user_passkeys.js"), "utf8"), context);
	assert.equal(typeof handlers.refresh, "function");
});
