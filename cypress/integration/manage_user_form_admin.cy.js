// Copyright (c) 2026, Frappe Passkeys Contributors
// License: MIT. See LICENSE
//
// A System Manager on ANOTHER user's User form (user_passkeys.js): the Passkeys section lists that
// user's passkeys with Disable on each enabled one, and Allow password sign-in again while their
// passkey-only sign-in is on. Both ask first, then write through frappe.client.set_value, so the
// DocType controllers run (sign-out, email, audit, the lockout guard).

const chromium_only = Cypress.isBrowser({ family: "chromium" }) ? describe : describe.skip;
const ADMIN = "Administrator";
const PW = () => Cypress.env("adminPassword") || "admin";
const TARGET = `passkey-admin-target-${Date.now()}@example.com`;
const TARGET_PW = "passkey-admin-target-password";

const handle_name = () =>
	cy.call("frappe.client.get_value", {
		doctype: "WebAuthn User Handle",
		filters: { user: TARGET },
		fieldname: "name",
	}).then((body) => body.message.name);
const set_passkey_only = (value) =>
	handle_name().then((name) =>
		cy.call("frappe.client.set_value", {
			doctype: "WebAuthn User Handle",
			name,
			fieldname: "passkey_only_login",
			value,
		})
	);
const inventory = () => cy.get(".passkey-admin-inventory:visible", { timeout: 20000 });
// v15's show_alert is a .desk-alert, v16's an .es-toast.
const toast = (text) => cy.contains(".desk-alert, .es-toast", text, { timeout: 20000 });
const confirm_dialog = () => cy.get(".modal.show .modal-dialog:visible", { timeout: 20000 }).last();

chromium_only("passkey management — another user's User form", () => {
	before(() => {
		cy.enable_virtual_authenticator();
		cy.login(ADMIN, PW());
		cy.visit_desk(ADMIN);
		cy.setup_passkey_settings();
		cy.ensure_sf_user(TARGET, TARGET_PW);
		cy.purge_server_passkeys(TARGET);
		// Two passkeys, one per fresh authenticator state (a second create() on the same one is excluded).
		// register_passkey resets a rate limit first, which only a System Manager may do.
		cy.clear_virtual_credentials();
		cy.register_passkey(TARGET, TARGET_PW, { surface: "portal" });
		cy.login(ADMIN, PW());
		cy.clear_virtual_credentials();
		cy.register_passkey(TARGET, TARGET_PW, { surface: "portal" });
	});

	beforeEach(() => {
		cy.login(ADMIN, PW());
		cy.visit_desk(ADMIN);
		cy.clear_user_rate_limits(ADMIN);
	});

	after(() => {
		cy.login(ADMIN, PW());
		cy.visit_desk(ADMIN);
		cy.purge_server_passkeys(TARGET);
		cy.delete_test_user(TARGET);
		cy.disable_virtual_authenticator();
		cy.clearCookies();
	});

	it("Allow password sign-in again asks first, then turns passkey-only sign-in off", () => {
		set_passkey_only(1);
		cy.open_user_passkeys(TARGET);
		inventory().find(".passkey-admin-passkey-only").should("contain", "Passkey-only sign-in: On")
			.contains("button", "Allow password sign-in again").click();
		confirm_dialog().within(() => {
			cy.get(".modal-title").should("contain", "Allow password sign-in again?");
			cy.get(".modal-body").should("contain", "This doesn't set a password.");
			cy.get(".btn-modal-primary").should("contain", "Allow password sign-in").click();
		});
		toast(`Passkey-only sign-in is off for ${TARGET}.`);
		inventory().find(".passkey-admin-passkey-only").should("not.exist");
		handle_name().then((name) =>
			cy.call("frappe.client.get_value", {
				doctype: "WebAuthn User Handle",
				filters: { name },
				fieldname: "passkey_only_login",
			}).its("message.passkey_only_login").should("eq", 0)
		);
	});

	it("Disable asks first, then turns that passkey off and the card shows it", () => {
		set_passkey_only(0);
		cy.open_user_passkeys(TARGET);
		inventory().find(".passkey-card").should("have.length", 2);
		inventory().find(".passkey-card").first().then(($card) => {
			const name = $card.attr("data-name");
			const label = $card.find(".passkey-card-label").text();
			cy.wrap($card).find(".passkey-disable").should("have.attr", "aria-label", `Disable passkey ${label}`).click();
			confirm_dialog().within(() => {
				cy.get(".modal-title").should("contain", `Disable ${label}?`);
				cy.get(".btn-modal-primary").should("contain", "Disable passkey").click();
			});
			toast(`${label} is disabled and can't be used to sign in.`);
			inventory().find(`.passkey-card[data-name="${name}"]`).should("have.class", "passkey-card-disabled")
				.find(".passkey-disable").should("not.exist");
			inventory().find(".passkey-disable").should("have.length", 1);
			cy.call("frappe.client.get_value", { doctype: "WebAuthn Credential", filters: { name }, fieldname: "enabled" })
				.its("message.enabled").should("eq", 0);
		});
	});
});
