// Copyright (c) 2026, Frappe Passkeys Contributors
// License: MIT. See LICENSE
//
// Credential-management on the Desk User form: the "Passkeys" section (a Custom
// Field Section Break + HTML wrapper in the Settings tab, installed by
// install.sync_user_form_section) renders one card per credential (label +
// Synced / Saved on one device only badge + rename/delete) plus add + empty state. Rename is
// display-only; delete is confirm + sudo-gated (a cold sudo window triggers a
// passkeys.manage confirmation before the delete retries).

const chromium_only = Cypress.isBrowser({ family: "chromium" }) ? describe : describe.skip;
const USER = "Administrator";
const PW = () => Cypress.env("adminPassword") || "admin";
const CLEAR_SUDO = "passkeys.tests.ui_test_helpers.clear_sudo_window";

const visit_user_passkeys = () => {
	cy.visit_desk(USER);
	cy.window().its("cur_frm.doc.name", { timeout: 20000 }).should("eq", USER);
	cy.document().then((doc) => {
		// The Passkeys section lives in the Settings tab now (right after the password
		// area), not the Connections tab.
		const tabs = Array.from(doc.querySelectorAll("a, button, [role='tab']"));
		const tab = tabs.find(
			(el) =>
				(el.textContent || "").trim() === "Settings" ||
				el.getAttribute("href") === "#user-settings_tab" ||
				el.getAttribute("data-target") === "#user-settings_tab" ||
				el.getAttribute("data-bs-target") === "#user-settings_tab" ||
				el.getAttribute("aria-controls") === "user-settings_tab"
		);
		expect(tab, "Settings tab").to.exist;
		tab.click();
	});
	cy.get("#user-settings_tab", { timeout: 20000 }).should("be.visible");
	// The "Passkeys" section is collapsible and renders collapsed by default
	// (install.py marks the Section Break collapsible: 1). Expand it — only if it is
	// currently collapsed — so its cards become visible; the toggle handler lives on
	// the section head.
	cy.get("#user-settings_tab [data-fieldname='passkeys_section'] .section-head", {
		timeout: 20000,
	}).then(($head) => {
		if ($head.hasClass("collapsed")) {
			cy.wrap($head).click();
		}
	});
};

const own_passkey_root = () => cy.get(".passkey-cards-root:visible", { timeout: 20000 }).last();

chromium_only("passkey management — User form", () => {
	describe("cards", () => {
		before(() => {
			cy.enable_virtual_authenticator();
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.setup_passkey_settings();
			cy.clear_user_rate_limits(USER); // start from a clean per-user rate-limit budget
			cy.purge_server_passkeys(USER);
		});

		after(() => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.purge_server_passkeys(USER);
			cy.disable_virtual_authenticator();
			cy.clearCookies();
		});

		it("the user menu's My Passkeys opens your own User form at its Passkeys section", () => {
			cy.login(USER, PW());
			cy.visit("/app");
			cy.window().its("frappe.boot.versions.frappe", { timeout: 20000 }).then((version) => {
				cy.window().then((win) => {
					const item = (win.frappe.boot.navbar_settings.settings_dropdown || [])
						.find((row) => row.item_label === "My Passkeys");
					// v15 never syncs app navbar items; its My Settings opens the User form instead.
					if (parseInt(version, 10) < 16) return expect(item, "no app item on v15").to.be.undefined;
					expect(item, "My Passkeys in the user menu").to.exist;
					win.frappe.utils.eval(item.action);
				});
				if (parseInt(version, 10) < 16) return;
				cy.window().its("cur_frm.doc.name", { timeout: 20000 }).should("eq", USER);
				own_passkey_root().should("be.visible");
			});
		});

		it("shows the empty state with a You-haven't-added hero when there are no passkeys", () => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.purge_server_passkeys(USER);
			visit_user_passkeys();
			own_passkey_root().within(() => {
				cy.get(".no-result", { timeout: 20000 }).should("exist");
				cy.get(".no-result").should("contain.text", "You haven't added a passkey yet.");
				cy.get(".no-result .btn-primary").should("be.visible");
			});
		});

		it("fetches the provider-name map under the app version, so an update skips a cached copy", () => {
			cy.login(USER, PW());
			cy.visit_desk(USER, { onBeforeLoad: (win) => { cy.spy(win, "fetch").as("fetch"); } });
			// The cards render only after the map request settles.
			cy.get(".passkey-cards-root .no-result, .passkey-cards-root .passkey-card", { timeout: 20000 }).should("exist");
			cy.window().its("frappe.boot.versions.passkeys").should("be.a", "string").and("not.be.empty").then((version) => {
				cy.get("@fetch").should("have.been.calledWith", `/assets/passkeys/aaguid-map.json?v=${encodeURIComponent(version)}`);
			});
		});

		it("renders a card per credential with an accessible label + backup badge", () => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.purge_server_passkeys(USER);
			cy.clear_virtual_credentials();
			cy.register_passkey(USER, PW());
			cy.login(USER, PW()); // fresh login ⇒ live sudo window for later mutations
			visit_user_passkeys();
			own_passkey_root().within(() => {
				cy.get(".passkey-card", { timeout: 20000 }).should("have.length", 1);
				// the virtual authenticator is not backup-eligible (support/commands.js)
				cy.get(".passkey-card .indicator-pill").first().should("have.text", "Saved on one device only");
				cy.get(".passkey-card .passkey-rename")
					.should("have.attr", "aria-label")
					.and("match", /^Rename passkey /);
				cy.get(".passkey-card .passkey-delete")
					.should("have.attr", "aria-label")
					.and("match", /^Delete passkey /);
			});
		});

		it("renames a credential inline (display-only, no sudo prompt)", () => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.purge_server_passkeys(USER);
			cy.clear_virtual_credentials();
			cy.register_passkey(USER, PW());
			cy.login(USER, PW());
			visit_user_passkeys();
			own_passkey_root().find(".passkey-card .passkey-rename", { timeout: 20000 }).first().click();
			cy.get(".modal-dialog input[data-fieldname='label'], .modal-dialog input")
				.first()
				.clear()
				.type("My laptop");
			cy.get(".modal-dialog:visible")
				.contains(".btn-modal-primary, .btn-primary", "Save")
				.click();
			own_passkey_root().find(".passkey-card .passkey-card-label", { timeout: 20000 }).should("contain.text", "My laptop");
		});
	});

	describe("sudo-gated delete", () => {
		before(() => {
			cy.enable_virtual_authenticator();
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.setup_passkey_settings();
		});

		beforeEach(() => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.clear_user_rate_limits(USER); // each test starts from a clean per-user rate-limit budget
			cy.purge_server_passkeys(USER);
			cy.clear_virtual_credentials();
			cy.register_passkey(USER, PW());
			cy.clear_virtual_credentials();
			cy.register_passkey(USER, PW());
			cy.login(USER, PW());
		});

		after(() => {
			cy.login(USER, PW());
			cy.visit_desk(USER);
			cy.purge_server_passkeys(USER);
			cy.disable_virtual_authenticator();
			cy.clearCookies();
		});

		it("deletes without a re-prompt while the fresh-login sudo window is live", () => {
			cy.login(USER, PW()); // fresh window
			visit_user_passkeys();
			own_passkey_root().find(".passkey-card", { timeout: 20000 }).should("have.length", 2);
			own_passkey_root().find(".passkey-card .passkey-delete").first().click();
			cy.get(".modal-dialog:visible")
				.should("contain.text", "You'll be signed out everywhere else and will need to sign in there again. You'll stay signed in here.")
				.contains(".btn-modal-primary, .btn-primary", "Remove passkey")
				.click();
			own_passkey_root().find(".passkey-card", { timeout: 20000 }).should("have.length", 1);
		});

		it("shows a message the delete sends back the way Frappe's msgprint does", () => {
			const warning = "Some of this account's sessions may still be signed in.";
			cy.login(USER, PW());
			visit_user_passkeys();
			// The server sends it when the sign-out can't finish; here it is added to a real delete.
			cy.intercept("POST", "**/api/method/passkeys.api.credentials.delete_credential", (req) => {
				req.continue((res) => {
					res.body._server_messages = JSON.stringify([JSON.stringify({ message: warning, indicator: "orange" })]);
				});
			}).as("delete");
			own_passkey_root().find(".passkey-card .passkey-delete", { timeout: 20000 }).first().click();
			cy.get(".modal-dialog:visible").contains(".btn-modal-primary, .btn-primary", "Remove passkey").click();
			cy.wait("@delete").its("response.statusCode").should("eq", 200);
			cy.get(".msgprint:visible", { timeout: 20000 })
				.should("have.text", warning)
				.closest(".modal-dialog")
				.find(".modal-header .indicator")
				.should("have.class", "orange");
			own_passkey_root().find(".passkey-card", { timeout: 20000 }).should("have.length", 1);
		});

		it("confirms it's you with the passkey sheet the cold-window dialog opens, with no click in it", () => {
			cy.login(USER, PW());
			visit_user_passkeys();
			// expire the fresh-login window so delete must re-confirm
			cy.call(CLEAR_SUDO, {});
			cy.intercept("POST", "**/api/method/passkeys.confirm.begin_confirmation").as("begin_confirmation");
			cy.intercept("POST", "**/api/method/passkeys.confirm.verify_confirmation").as("verify_confirmation");
			own_passkey_root().find(".passkey-card .passkey-delete", { timeout: 20000 }).first().click();
			// A real press, so the confirmation follows the user's own action.
			cy.get(".modal-dialog:visible")
				.contains(".btn-modal-primary, .btn-primary", "Remove passkey")
				.real_press();
			// a passkeys.manage confirmation; its dialog opens the sheet, and the virtual
			// authenticator's auto-UV answers it → credential removed
			cy.wait("@begin_confirmation").its("request.body.action").should("eq", "passkeys.manage");
			cy.wait("@verify_confirmation").its("response.statusCode").should("eq", 200);
			own_passkey_root().find(".passkey-card", { timeout: 20000 }).should("have.length", 1);
		});
	});
});
