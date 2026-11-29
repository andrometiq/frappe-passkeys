// Copyright (c) 2026, Frappe Passkeys Contributors
// License: MIT. See LICENSE
//
// Enrollment-nudge cadence UX. The post-login nudge
// shows on Desk boot only when: the nudge knob is on ∧ credential_count == 0 ∧
// detection passes ∧ server-side cadence allows (declines < max_prompts ∧
// last_shown ≥ cooldown ∧ not opted out). Counters are SERVER-side per-user, so a
// user gets N prompts total, never N-per-browser. "Not now" records a decline;
// "Don't ask again" opts out. Needs nudge test helpers — see the manifest.

const chromium_only = Cypress.isBrowser({ family: "chromium" }) ? describe : describe.skip;
const USER = "Administrator";
const PW = () => Cypress.env("adminPassword") || "admin";
const CONFIGURE_NUDGE = "passkeys.tests.ui_test_helpers.configure_nudge";
const SEED_NUDGE = "passkeys.tests.ui_test_helpers.seed_nudge_state";
const GET_NUDGE = "passkeys.tests.ui_test_helpers.get_nudge_state";

const wait_for_nudge_record = () =>
	cy.wait("@record_nudge", { timeout: 20000 }).its("response.statusCode").should("be.within", 200, 299);

chromium_only("passkey enrollment nudge — cadence", () => {
	before(() => {
		cy.enable_virtual_authenticator();
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.setup_passkey_settings();
		cy.purge_server_passkeys(USER); // credential_count must be 0 for the nudge
		cy.call(CONFIGURE_NUDGE, { max_prompts: 3, cooldown_days: 30, conditional_create: 0 });
	});

	after(() => {
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.purge_server_passkeys(USER);
		cy.disable_virtual_authenticator();
		cy.clearCookies();
	});

	beforeEach(() => {
		cy.login(USER, PW());
		// Each test fires record_nudge (shown/declined/opt_out); across a full
		// suite + reruns the 30/hr/user budget fills and record_nudge 429s. Start
		// each test from a clean per-user budget.
		cy.clear_user_rate_limits(USER);
		cy.call(SEED_NUDGE, { declines: 0, last_shown: null, opt_out: 0 });
	});

	it("shows the convenience-first nudge dialog with the three affordances", () => {
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.get(".modal-dialog", { timeout: 20000 }).should("be.visible");
		cy.get(".modal-dialog .modal-title").should("contain.text", "Sign in faster next time");
		cy.get(".modal-dialog").within(() => {
			cy.contains("Add a passkey").should("exist");
			cy.contains("Not now").should("exist");
			cy.contains("Don't ask again").should("exist");
		});
	});

	it("on a phone the nudge stacks full-width buttons, main action first", () => {
		cy.viewport(390, 844);
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.get(".modal-dialog .modal-footer", { timeout: 20000 }).should("be.visible").then(($footer) => {
			const footer = $footer[0];
			const style = getComputedStyle(footer);
			const inner = footer.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
			const button = (label) => Array.from(footer.querySelectorAll("button"))
				.find((node) => node.offsetParent && node.textContent.trim() === label);
			const add = button("Add a passkey").getBoundingClientRect();
			const later = button("Not now").getBoundingClientRect();
			const never = button("Don't ask again").getBoundingClientRect();
			expect(add.top, "the main action is on top").to.be.lessThan(later.top);
			expect(later.top).to.be.lessThan(never.top);
			for (const [name, rect] of [["Add a passkey", add], ["Not now", later], ["Don't ask again", never]]) {
				expect(Math.abs(rect.width - inner), `${name} spans the footer`).to.be.lessThan(2);
			}
		});
	});

	it("'Not now' records a server-side decline", () => {
		cy.intercept_frappe_method("passkeys.passkey.record_nudge", "record_nudge");
		cy.login(USER, PW());
		cy.visit_desk(USER);
		wait_for_nudge_record(); // shown
		cy.get(".modal-dialog", { timeout: 20000 }).contains("Not now").click();
		wait_for_nudge_record(); // declined
		cy.call(GET_NUDGE, {}).then((state) => {
			expect((state.message || state).declines).to.be.greaterThan(0);
		});
	});

	it("'Don't ask again' opts out — no nudge on the next login", () => {
		cy.intercept_frappe_method("passkeys.passkey.record_nudge", "record_nudge");
		cy.login(USER, PW());
		cy.visit_desk(USER);
		wait_for_nudge_record(); // shown
		cy.get(".modal-dialog", { timeout: 20000 }).contains("Don't ask again").click();
		wait_for_nudge_record(); // opt_out
		cy.call(GET_NUDGE, {}).then((state) => {
			expect((state.message || state).opt_out).to.eq(1);
		});
		cy.login(USER, PW());
		cy.visit_desk(USER);
		// Wait for the boot nudge DECISION to complete (deterministic signal set
		// whichever way it decides — passkey_desk.bundle.js markNudgeEvaluated),
		// then assert it chose NOT to open the dialog. No arbitrary settle timer.
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		cy.get(".modal-dialog .modal-title:contains('Sign in faster next time')").should("not.exist");
	});

	it("stops nudging once the decline cap is reached (server counters)", () => {
		cy.call(SEED_NUDGE, { declines: 3, last_shown: null, opt_out: 0 });
		cy.login(USER, PW());
		cy.visit_desk(USER);
		cy.get('html[data-passkeys-nudge-evaluated="true"]', { timeout: 20000 });
		cy.get(".modal-dialog .modal-title:contains('Sign in faster next time')").should("not.exist");
	});
});
