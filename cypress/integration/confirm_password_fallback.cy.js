// Copyright (c) 2026, Frappe Passkeys Contributors
// License: MIT. See LICENSE
//
// Password fallback. For an allow_password_fallback
// action with no usable passkey, the dialog offers a password tab;
// reauth_password{pwd, action, payload_fingerprint} mints a password-method grant
// that authorizes the retry. Wrong password retries in-dialog. Closing the dialog while the
// password is checked cancels. A allow_password_fallback=False action offers no password door
// (fallback_unavailable).

const chromium_only = Cypress.isBrowser({ family: "chromium" }) ? describe : describe.skip;
const USER = "Administrator";
const PW = () => Cypress.env("adminPassword") || "admin";
const FALLBACK_USER = `passkey-confirm-fallback-${Date.now()}@example.com`;
const FALLBACK_PW = "passkey-confirm-fallback-password";
const PROBE = "passkeys.tests.ui_test_helpers.confirm_probe";
const PROBE_ACTION = "passkeys.tests.confirm_probe";
const PROBE_PK_ONLY = "passkeys.tests.ui_test_helpers.confirm_probe_passkey_only";
const SEED_NUDGE = "passkeys.tests.ui_test_helpers.seed_nudge_state";

const ensure_desk_access = (user) =>
	cy.call("frappe.client.get", { doctype: "User", name: user }).then((body) => {
		const doc = body.message;
		const roles = doc.roles || [];
		if (!roles.some((row) => row.role === "System Manager")) {
			roles.push({ role: "System Manager" });
			return cy.call("frappe.client.save", { doc: { ...doc, roles } });
		}
		return null;
	});

// WCAG relative luminance and contrast of two computed CSS colours.
const channels = (css) => css.match(/[\d.]+/g).map(Number);
const luminance = (css) => {
	const [r, g, b] = channels(css).slice(0, 3).map((v) => {
		const c = v / 255;
		return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
	});
	return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => {
	const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
	return (high + 0.05) / (low + 0.05);
};
// The first opaque background behind an element.
const background = (node) => {
	for (; node; node = node.parentElement) {
		const color = getComputedStyle(node).backgroundColor;
		if (channels(color)[3] !== 0) return color;
	}
	return "rgb(255, 255, 255)";
};

chromium_only("passkey action-confirmation — password fallback", () => {
	before(() => {
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.setup_passkey_settings();
		cy.ensure_sf_user(FALLBACK_USER, FALLBACK_PW);
		ensure_desk_access(FALLBACK_USER);
		cy.purge_server_passkeys(FALLBACK_USER); // no passkey → the dialog leads with password
	});

	after(() => {
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.purge_server_passkeys(FALLBACK_USER);
		cy.delete_test_user(FALLBACK_USER);
		cy.clearCookies();
	});

	it("mints a password-method grant and authorizes the action", () => {
		cy.login(FALLBACK_USER, FALLBACK_PW);
		// This passkey-less user is nudge-eligible; the enrollment nudge would cover the dialog.
		cy.call(SEED_NUDGE, { declines: 0, last_shown: null, opt_out: 1 });
		cy.visit_desk(FALLBACK_USER);
		// A dialog opened before the initial desk render is hidden by it.
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		cy.request("/api/method/frappe.auth.get_logged_user")
			.its("body.message")
			.should("eq", FALLBACK_USER);
		cy.window().its("frappe.session.user").should("eq", FALLBACK_USER);
		cy.intercept("POST", "**/api/method/passkeys.confirm.reauth_password").as("reauthPassword");
		cy.window().then((win) => {
			delete win.__passkey_confirm_call;
		});
		cy.window().then((win) => {
			win.__passkey_confirm_call = win.frappe.passkeys.call(PROBE, { token: "PF1" });
		});
		cy.get(".passkey-confirm").should("be.visible");
		cy.get(".passkey-confirm-passkey").should("not.exist");
		cy.get(".passkey-confirm-pw").clear().type(FALLBACK_PW, { delay: 0 }).should("have.value", FALLBACK_PW);
		cy.get(".passkey-confirm-pwgo").click();
		cy.wait("@reauthPassword").then(({ request, response }) => {
			expect(request.body.pwd).to.eq(FALLBACK_PW);
			expect(request.body.action).to.eq(PROBE_ACTION);
			expect(response.statusCode).to.eq(200);
		});
		cy.window().then((win) =>
			cy.wrap(win.__passkey_confirm_call, { timeout: 20000 }).then((message) => {
				expect(message.confirmed).to.eq(true);
				expect(message.token).to.eq("PF1");
			})
		);
	});

	it("shows a wrong password in red and marks the field", () => {
		cy.login(FALLBACK_USER, FALLBACK_PW);
		cy.call(SEED_NUDGE, { declines: 0, last_shown: null, opt_out: 1 });
		cy.visit_desk(FALLBACK_USER);
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		cy.window().its("frappe.session.user").should("eq", FALLBACK_USER);
		cy.intercept("POST", "**/api/method/passkeys.confirm.reauth_password").as("reauthPassword");
		cy.window().then((win) => {
			win.frappe.passkeys.call(PROBE, { token: "PF-wrong" }).catch(() => {}); // cancelled below
		});
		cy.get(".passkey-confirm-pw").should("be.visible").type("not-the-password", { delay: 0 });
		cy.get(".passkey-confirm-pwgo").click();
		cy.wait("@reauthPassword");
		cy.get(".modal.show .passkey-confirm-msg")
			.should("have.class", "passkey-confirm-msg--error")
			.and("not.be.empty")
			.and(($box) => {
				const [red, green, blue] = getComputedStyle($box[0]).color.match(/\d+/g).map(Number);
				expect(red, "the message is red").to.be.greaterThan(Math.max(green, blue) + 60);
			});
		cy.get(".passkey-confirm-pw").should("have.attr", "aria-invalid", "true").type("{esc}");
	});

	it("keeps the wrong-password red readable in dark mode", () => {
		cy.login(FALLBACK_USER, FALLBACK_PW);
		cy.call(SEED_NUDGE, { declines: 0, last_shown: null, opt_out: 1 });
		cy.visit_desk(FALLBACK_USER);
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		cy.window().its("frappe.session.user").should("eq", FALLBACK_USER);
		cy.document().then((doc) => { doc.documentElement.dataset.theme = "dark"; });
		cy.intercept("POST", "**/api/method/passkeys.confirm.reauth_password").as("reauthPassword");
		cy.window().then((win) => {
			win.frappe.passkeys.call(PROBE, { token: "PF-dark" }).catch(() => {}); // cancelled below
		});
		cy.get(".passkey-confirm-pw").should("be.visible").type("not-the-password", { delay: 0 });
		cy.get(".passkey-confirm-pwgo").click();
		cy.wait("@reauthPassword");
		// WCAG 1.4.3: text at least 4.5:1 against the dialog; 1.4.11: the field's border at least 3:1.
		cy.get(".modal.show .passkey-confirm-msg").should("have.class", "passkey-confirm-msg--error").and(($box) => {
			expect(contrast(getComputedStyle($box[0]).color, background($box[0])), "message contrast").to.be.at.least(4.5);
		});
		cy.get(".passkey-confirm-pw").should("have.attr", "aria-invalid", "true").and(($field) => {
			expect(contrast(getComputedStyle($field[0]).borderTopColor, background($field[0].parentElement)),
				"border contrast").to.be.at.least(3);
		}).type("{esc}");
	});

	it("closing the dialog while the password is checked cancels: a wrong one opens nothing, a right one runs nothing", () => {
		cy.login(FALLBACK_USER, FALLBACK_PW);
		cy.call(SEED_NUDGE, { declines: 0, last_shown: null, opt_out: 1 });
		cy.visit_desk(FALLBACK_USER);
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		let checks = 0;
		// Each check answers late, so the dialog closes while it runs.
		cy.intercept("POST", "**/api/method/passkeys.confirm.reauth_password", (req) => {
			checks += 1;
			req.continue((res) => {
				res.setDelay(1500);
			});
		}).as("reauthPassword");
		cy.intercept("POST", `**/api/method/${PROBE}`).as("probe");
		[
			["not-the-password", 1],
			[FALLBACK_PW, 2],
		].forEach(([password, check]) => {
			cy.window().then((win) => {
				win.__confirm_reject = null;
				win.frappe.passkeys.call(PROBE, { token: "PF2" }).catch((err) => (win.__confirm_reject = err));
			});
			cy.get(".modal.show .passkey-confirm-pw").should("be.visible").type(password, { delay: 0 });
			cy.get(".modal.show .passkey-confirm-pwgo").click();
			cy.wrap(null).should(() => expect(checks).to.eq(check));
			cy.focused().type("{esc}");
			cy.get(".modal.show").should("not.exist");
			cy.window().its("__confirm_reject.code").should("eq", "user_cancelled");
			cy.wait("@reauthPassword").then(({ response }) => {
				// The right password really passed the check: its grant arrived and went unused.
				if (password === FALLBACK_PW) {
					expect(response.statusCode).to.eq(200);
					expect(response.body.message).to.have.property("grant");
				} else {
					expect(response.statusCode).to.not.eq(200);
				}
			});
			cy.get(".modal.show").should("not.exist");
		});
		// One try per call: the right password's grant was never used.
		cy.get("@probe.all").should("have.length", 2);
	});

	it("offers no password door when the action forbids fallback", () => {
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.purge_server_passkeys(FALLBACK_USER);
		cy.login(FALLBACK_USER, FALLBACK_PW);
		cy.visit_desk(FALLBACK_USER);
		cy.window().then((win) => {
			const p = win.frappe.passkeys
				.call(PROBE_PK_ONLY, { token: "X" })
				.then(() => {
					throw new Error("expected rejection");
				})
				.catch((err) => err);
			return cy.wrap(p, { timeout: 20000 }).then((err) => {
				expect(err.code).to.eq("fallback_unavailable");
				cy.get(".passkey-confirm").should("not.exist");
			});
		});
	});
});
