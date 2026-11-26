// Copyright (c) 2026, Frappe Passkeys Contributors
// License: MIT. See LICENSE
//
// The Quickstart (docs/quickstart.md) from step 2 on, through the real UI: on shipped
// defaults an admin ticks Login with Passkey and saves, creates a passkey from the Desk
// prompt, logs out and signs in with it. Keep it in step with the Quickstart's wording.
//
// The app accepts a plain-http origin only for localhost (in developer mode), so the walk
// runs at http://localhost on the bench's port, with host_name set to that origin.

const chromium_only = Cypress.isBrowser({ family: "chromium" }) ? describe : describe.skip;
const USER = "Administrator";
const PW = () => Cypress.env("adminPassword") || "admin";
const SITE = new URL(Cypress.config("baseUrl"));
const ORIGIN = `http://localhost${SITE.port ? `:${SITE.port}` : ""}`;
const HELPERS = "passkeys.tests.ui_test_helpers";

const open_dialog = (title) =>
	cy.contains(".modal.show .modal-title", title, { timeout: 20000 }).closest(".modal.show");

chromium_only("Quickstart walk", { baseUrl: ORIGIN }, () => {
	let previous_host_name;

	before(() => {
		cy.enable_virtual_authenticator();
		cy.login(USER, PW());
		cy.call(`${HELPERS}.reset_passkey_settings`);
		cy.call(`${HELPERS}.set_host_name`, { host_name: ORIGIN }).then((r) => {
			previous_host_name = r.message.previous;
		});
		cy.purge_server_passkeys(USER);
		cy.clear_registration_rate_limit(USER);
		cy.clear_guest_ceremony_rate_limit();
	});

	after(() => {
		cy.login(USER, PW());
		cy.purge_server_passkeys(USER);
		cy.call(`${HELPERS}.reset_passkey_settings`);
		cy.then(() => cy.call(`${HELPERS}.set_host_name`, { host_name: previous_host_name }));
		cy.disable_virtual_authenticator();
		cy.clearCookies();
	});

	it("turns passkeys on, adds one from the Desk prompt and signs in with it", () => {
		cy.disable_conditional_on_every_page();
		cy.intercept("POST", "/api/method/frappe.desk.form.save.savedocs").as("save");
		cy.intercept_frappe_method("passkeys.api.registration.verify_registration", "verify_registration");
		cy.intercept_frappe_method("passkeys.passkey.verify_login", "verify_login");

		// Step 3: Login Modes → Login with Passkey → Save.
		cy.login(USER, PW());
		cy.visit("/app/passkey-settings");
		cy.window().its("cur_frm.doc.doctype").should("eq", "Passkey Settings");
		cy.get(".form-tabs .nav-link[data-fieldname='login_modes_tab']").click();
		cy.get("[data-fieldname='login_with_passkey'] input[type='checkbox']").filter(":visible").check();
		// The Save button's own call; on v15 the button is hidden once the form scrolls to the checkbox.
		cy.window().then((win) => win.cur_frm.save());
		cy.wait("@save").its("response.statusCode").should("eq", 200);
		cy.window().should((win) => {
			expect(win.cur_frm.doc.login_with_passkey, "saved Login with Passkey").to.eq(1);
			expect(win.cur_frm.is_dirty(), "form saved").to.be.false;
		});

		// Step 4: reload → "Set up a passkey to continue" → Create a passkey.
		cy.reload();
		open_dialog("Set up a passkey to continue").contains("button", "Create a passkey").click();
		cy.wait("@verify_registration").its("response.statusCode").should("eq", 200);
		cy.contains(".modal.show .modal-title", "Set up a passkey to continue").should("not.exist");

		// Step 5: log out, then Sign in with a passkey.
		cy.window().then((win) => win.frappe.app.logout());
		open_dialog("Confirm").contains("button", "Yes").click();
		cy.location("pathname").should("eq", "/login");
		// Cypress's proxy keeps its own copy of the cookies from a page the app navigates to (this
		// /login) and sends that copy with the next page request, while the sign-in's new session
		// cookie reaches only the browser. Open the login page afresh so the page request after the
		// sign-in carries the browser's own cookie.
		cy.clearCookies();
		cy.visit("/login");
		cy.get("#passkey-login-btn").should("be.visible").click();
		cy.wait("@verify_login").its("response.statusCode").should("eq", 200);
		cy.location("pathname", { timeout: 20000 }).should("match", /^\/(app|desk)/);
		cy.window().its("frappe.session.user").should("eq", USER);
		cy.call(`${HELPERS}.credential_count`, { user: USER }).its("message").should("eq", 1);
	});
});
