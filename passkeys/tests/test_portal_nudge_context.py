# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Portal enrollment-nudge delivery on authenticated website renders.
``shims/portal_nudge.website_context`` carries the portal bundle +
the ``frappe.boot.passkeys`` bridge to EVERY authenticated portal page (not only
``/passkeys``), so a portal-only user who never opens ``/passkeys`` still meets the
adoption nudge. Mirrors the login-shim ``website_context`` test idiom
(``test_dormancy.test_website_context_appends_no_login_bundle``); the dormant no-op
leg lives with the other hook no-ops in ``test_dormancy.py``."""

from unittest.mock import patch

import frappe

from passkeys import __version__, boot
from passkeys.install import DEFAULTS_PARENT
from passkeys.shims import portal_nudge
from passkeys.tests.committed_state import delete_fixture
from passkeys.tests.compat import IntegrationTestCase, PinnedSiteRp, flush_settings_cache
from passkeys.tests.factories import make_user
from passkeys.www import passkeys as passkeys_page
from passkeys.www.passkeys import PORTAL_CSS, PORTAL_JS

RP_ID = "example.com"

_SETTINGS_FIELDS = (
	"passkey_rp_id",
	"passkey_origins",
	"login_with_passkey",
	"passkey_as_second_factor",
	"passkey_enforce_scope",
	"passkey_enforce_privileged_always",
	"passkey_everyone_else",
	"passkey_nudge_max_prompts",
	"passkey_nudge_cooldown_days",
)


class PortalNudgeContextTest(PinnedSiteRp, IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self._snapshot = frappe.db.get_singles_dict("Passkey Settings")
		settings = frappe.get_doc("Passkey Settings")
		settings.passkey_rp_id = RP_ID
		settings.passkey_origins = "https://example.com"
		settings.login_with_passkey = 1  # a first-factor mode on ⇒ any-mode gate true
		settings.passkey_as_second_factor = 0
		settings.passkey_enforce_scope = "No one"
		settings.passkey_enforce_privileged_always = 0
		settings.passkey_everyone_else = "Nudge"
		settings.passkey_nudge_max_prompts = 3
		settings.passkey_nudge_cooldown_days = 30
		settings.save(ignore_permissions=True)
		flush_settings_cache()
		self.addCleanup(self._restore)
		self.addCleanup(frappe.set_user, "Administrator")

	def _restore(self):
		frappe.set_user("Administrator")
		for field in _SETTINGS_FIELDS:
			frappe.db.set_single_value("Passkey Settings", field, self._snapshot.get(field) or 0)
		flush_settings_cache()

	def _user(self) -> str:
		user = make_user()
		self.addCleanup(
			delete_fixture, "User", user, force=1, ignore_permissions=True, delete_permanently=True
		)
		self.addCleanup(
			frappe.db.delete, "DefaultValue", {"parent": DEFAULTS_PARENT, "defkey": f"{user}_passkey_nudge"}
		)
		return user

	def _ctx(self, path="app/dashboard", **kw):
		"""A minimal website-render context: ``get_website_settings`` always seeds
		``context.boot`` (the base template renders it into ``frappe.boot``)."""
		return frappe._dict(path=path, boot=frappe._dict(), **kw)

	def test_bundles_are_added_to_copies_of_core_hook_lists(self):
		"""Core seeds every render with the cached ``web_include_*`` hook lists. An
		in-place append leaked the login bundle onto every later page of that worker,
		where its background ``begin_login`` signed users out after an RP change."""
		from passkeys.shims import login_page

		user = self._user()
		for render, path, as_user, bundle in (
			(login_page.website_context, "login", "Guest", "passkey_login.bundle.js"),
			(portal_nudge.website_context, "app/dashboard", user, "passkey_portal.bundle.js"),
		):
			with self.subTest(path=path):
				frappe.set_user(as_user)
				hook_js, hook_css = ["website_script.js"], []
				ctx = self._ctx(path=path, web_include_js=hook_js, web_include_css=hook_css)
				render(ctx)
				self.assertIn(bundle, ctx.web_include_js)
				self.assertEqual(ctx.web_include_js[0], "website_script.js")
				self.assertEqual((hook_js, hook_css), (["website_script.js"], []))

	# (a) authed portal render on a NON-/passkeys route, a mode on ⇒ the full portal
	#     bundle set (one self-gating bundle) + the server cadence verdict.
	def test_authed_portal_render_carries_nudge_bundle(self):
		user = self._user()
		frappe.set_user(user)
		ctx = self._ctx()
		portal_nudge.website_context(ctx)
		js = ctx.get("web_include_js", [])
		for asset in PORTAL_JS:  # common + manage_common + portal.bundle (order load-bearing)
			self.assertIn(asset, js)
		for asset in PORTAL_CSS:
			self.assertIn(asset, ctx.get("web_include_css", []))
		# boot bridge: frappe.boot.passkeys.nudge_state.eligible is the SERVER verdict
		pk = ctx.boot.get("passkeys")
		self.assertIsNotNone(pk)
		self.assertIn("eligible", pk["nudge_state"])
		self.assertTrue(pk["nudge_state"]["eligible"])  # fresh user, 0 creds, knob on

	# (d) SECURITY: the per-user boot payload (credential_count / nudge_state) must never
	#     enter Frappe's shared, path-keyed website page cache and be served to another
	#     user. The render is marked no-cache, and the session CSRF token is NOT baked into
	#     context.boot — core delivers it post-cache via frappe.csrf_token, so it never
	#     lands in cached HTML (regression guard for the cross-user cache-poisoning class).
	def test_authed_portal_render_is_no_cache_and_omits_csrf(self):
		self.addCleanup(setattr, frappe.local, "no_cache", False)
		frappe.local.no_cache = False
		user = self._user()
		frappe.set_user(user)
		ctx = self._ctx()
		portal_nudge.website_context(ctx)
		# the per-user payload was injected ...
		self.assertIsNotNone(ctx.boot.get("passkeys"))
		# ... so the response must be uncacheable (no cross-user cache poisoning) ...
		self.assertTrue(getattr(frappe.local, "no_cache", False))
		# ... and the live session CSRF token must NOT be in the (potentially cached) boot.
		self.assertNotIn("csrf_token", ctx.boot)

	# (g) An impersonated session reaches both portal surfaces flagged, so the portal
	#     bundle renders the cards read-only and shows no prompt.
	def test_portal_boot_flags_an_impersonated_session(self):
		user = self._user()
		frappe.set_user(user)
		frappe.session.data.impersonated_by = "Administrator"
		self.addCleanup(frappe.session.data.pop, "impersonated_by", None)
		ctx = self._ctx()
		portal_nudge.website_context(ctx)
		page = passkeys_page.get_context(frappe._dict(boot={}))
		self.assertIs(ctx.boot["passkeys"]["impersonated"], True)
		self.assertIs(page.boot["passkeys"]["impersonated"], True)

	# (h) /passkeys carries the app version where Desk's boot does, so the provider map is
	#     fetched fresh after an update.
	def test_passkeys_page_boot_carries_the_app_version(self):
		frappe.set_user(self._user())
		page = passkeys_page.get_context(frappe._dict(boot={}))
		self.assertEqual(page.boot["versions"], {"passkeys": __version__})

	# (i) /passkeys hands the bundle one boot payload, one way: core renders context.boot into
	#     frappe.boot after the page content, which carries the CSRF token the first POSTs read.
	def test_passkeys_page_carries_boot_and_csrf_only_in_context_boot(self):
		frappe.set_user(self._user())
		page = passkeys_page.get_context(frappe._dict(boot={}))
		self.assertEqual(page.boot["passkeys"]["enabled"], True)
		self.assertTrue(page.boot["csrf_token"])
		self.assertNotIn("passkeys", page)
		self.assertNotIn("csrf_token", page)

	# (b) Guest render ⇒ zero passkey bytes (the nudge is authenticated-only).
	def test_guest_render_ships_no_bundle(self):
		frappe.set_user("Guest")
		ctx = self._ctx()
		portal_nudge.website_context(ctx)
		self.assertNotIn("web_include_js", ctx)  # returns before touching the list
		self.assertNotIn("passkeys", ctx.boot)

	# (c) both modes off ⇒ nothing appended (the any-mode gate).
	def test_modes_off_ships_no_bundle(self):
		frappe.db.set_single_value("Passkey Settings", "login_with_passkey", 0)
		frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 0)
		flush_settings_cache()
		user = self._user()
		frappe.set_user(user)
		ctx = self._ctx()
		portal_nudge.website_context(ctx)
		self.assertFalse(any("passkey_portal" in a for a in ctx.get("web_include_js", [])))
		self.assertNotIn("passkeys", ctx.boot)  # no boot build on a disabled site

	# (e) Core runs /passkeys's controller before this hook, so the bundle and boot.passkeys are
	#     already there ⇒ no duplicate append and no boot rebuild.
	def test_no_double_inject_on_passkeys_page(self):
		frappe.set_user(self._user())
		page = passkeys_page.get_context(self._ctx(path="passkeys"))
		payload = page.boot["passkeys"]
		with patch.object(boot, "build_passkeys_boot") as build:
			portal_nudge.website_context(page)
		build.assert_not_called()
		self.assertIs(page.boot["passkeys"], payload)
		self.assertEqual(page.web_include_js, list(PORTAL_JS))  # unchanged — no duplicates
		self.assertEqual(page.web_include_css, list(PORTAL_CSS))

	# (f) Neither Desk nor portal boot computes the admin enrollment preview.
	def test_portal_render_skips_the_settings_preview_for_system_manager(self):
		frappe.set_user("Administrator")
		with patch.object(boot, "refresh_enforcement_preview") as preview:
			ctx = self._ctx()
			portal_nudge.website_context(ctx)
			page = passkeys_page.get_context(frappe._dict(boot={}))
			desk = frappe._dict()
			boot.extend_bootinfo(bootinfo=desk)
		self.assertNotIn("settings_context", ctx.boot["passkeys"])
		self.assertNotIn("settings_context", page.boot["passkeys"])
		preview.assert_not_called()
		self.assertNotIn("settings_context", desk.passkeys)
