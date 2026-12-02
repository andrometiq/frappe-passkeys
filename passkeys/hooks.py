app_name = "passkeys"
app_title = "Passkeys"
app_publisher = "Frappe Passkeys Contributors"
app_description = "Passkey (WebAuthn) authentication for Frappe"
app_email = "hello@andrometiq.com"
app_license = "MIT"
app_color = "#4F46E5"

# Read for the logo only (About dialog, v16+). Passkeys is a login add-on with no home of its
# own, so has_permission keeps it off the apps screen for everyone. Not app_logo_url: core counts
# those hooks to pick the navbar logo, and a third one flips an ERPNext site to Frappe's.
add_to_apps_screen = [
	{
		"name": app_name,
		"logo": "/assets/passkeys/images/passkeys-logo.svg",
		"title": app_title,
		"route": "/desk/passkey-settings",
		"has_permission": "passkeys.boot.hide_from_apps_screen",
	}
]

# Desk assets. Order is load-bearing: each bundle reads globals set by the ones above it
# (passkey_common → manage_common → headless → confirm → desk). Bare bundle names let
# core's bundled_asset() resolve content-hashed filenames. The confirm client ships
# regardless of login modes (@passkey_protected is re-auth, not login); the desk bundle
# self-gates on `frappe.boot.passkeys.enabled`.
app_include_js = [
	"passkey_common.bundle.js",
	"passkey_manage_common.bundle.js",
	"passkey_headless.bundle.js",
	"passkey_confirm.bundle.js",
	"passkey_desk.bundle.js",
	"passkey_site_alert.bundle.js",
]
app_include_css = [
	"passkey_confirm.bundle.css",
	"passkey_manage.bundle.css",
]

# User form: the "Passkeys" section. Passkey Settings form: banners + RP-ID confirm.
doctype_js = {
	"User": "public/js/user_passkeys.js",
	"Passkey Settings": "public/js/passkey_settings.js",
}

# The user menu's "My Passkeys": your own User form, scrolled to its Passkeys section (v16's
# scroll_to; a URL hash loses to the form's tab hash). v16 syncs app navbar items on migrate and,
# through navbar.sync_navbar_items, after install; v15 never adds them (one an admin adds does
# show), and its My Settings opens that form anyway.
standard_navbar_items = [
	{
		"item_label": "My Passkeys",
		"item_type": "Action",
		"action": "(frappe.route_options = {scroll_to: 'passkeys_html'}, frappe.set_route('user', frappe.session.user))",
		"condition": "!!(frappe.boot.passkeys && frappe.boot.passkeys.enabled)",
		"icon": "key",
		"is_standard": 1,
	}
]

# Installation
# ------------
# The native-core refusal runs before_install: an after_install raise would leave a
# half-installed, registered app.
before_install = ["passkeys.install.before_install"]
after_install = ["passkeys.install.after_install", "passkeys.navbar.sync_navbar_items"]

# Uninstallation
# --------------
before_uninstall = ["passkeys.install.before_uninstall"]

# Migration
# ---------
after_migrate = ["passkeys.install.sync_user_form_section"]

# Website integration: the login bundle on /login and the portal bundle + boot bridge on
# authenticated portal pages, only when a passkey mode is on. Every website render runs
# these, so both shims are webauthn-free and exception-hardened.
update_website_context = [
	"passkeys.shims.login_page.website_context",
	"passkeys.shims.portal_nudge.website_context",
]

# Boot: publishes bootinfo.passkeys (see boot.build_passkeys_boot). Every Desk boot.
extend_bootinfo = ["passkeys.boot.extend_bootinfo"]

# Every TTL-bound state prefix in state.py survives a site-cache clear: the limits, the password
# lock, ceremonies, uv-setups, grants, sudo windows, skip marks and ended-session marks. Left out, as
# a clear is meant to drop them: the shared action-policy copies (republished by the code) and the
# dormant-uninstall advisory (shown once per clear).
persistent_cache_keys = [
	"passkeys:otp-fallback:",
	"passkeys:ended-sessions",
	"passkeys:ratelimit:",
	"passkeys:pwfail:",
	"passkeys:ceremony:",
	"passkeys:uvsetup:",
	"passkeys:grant:",
	"passkeys:sudo:",
	"passkeys:enforcement-defer:",
]

# Session lifecycle
# -----------------
# Login veto: blocks non-passkey first-factor logins for a passkey_only_login user and
# enforces passkey-as-second-factor for enrolled users. It fires BEFORE make_session
# inside post_login on all three branches, so a raise aborts the login before any
# session exists. Passkey legs pass; otherwise only same-user re-auth or a request
# dispatched to core's exact impersonate method is exempt.
on_login = ["passkeys.auth_hooks.on_login_veto"]

# Sudo-window seed: after make_session, where the sid already exists (the on_login veto
# runs before it and cannot seed a sid-keyed window). Dropped after a logout that ended
# this session: on_logout notes the sid, after_request clears it once the outcome is known.
on_session_creation = ["passkeys.session.seed_sudo_window"]
on_logout = ["passkeys.session.clear_sudo_window"]

# Refuses a session this app ended (revoking a passkey) before the endpoint runs; with
# drop_ended_session below, two cache reads per signed-in request, none for Guest.
before_request = ["passkeys.session.refuse_ended_session"]

# The same check, after the endpoint (see before_request). The sudo-window clear above (a flag
# lookup unless this request logged out). UI-test sites only
# (passkeys_deterministic_test_cookies): drop stale sid cookie re-seeds, a dict lookup elsewhere;
# see cookie_determinism.py.
after_request = [
	"passkeys.session.drop_ended_session",
	"passkeys.session.clear_logged_out_sudo_window",
	"passkeys.cookie_determinism.strip_stale_sid_reseed",
]

# Document Events
# ---------------
doc_events = {
	"OAuth Bearer Token": {
		"before_insert": "passkeys.auth_hooks.guard_oauth_password_grant",
	},
	"User": {
		# Without this cascade, Link integrity blocks User deletion.
		"on_trash": "passkeys.passkey.cascade_delete_user_artifacts",
		"before_rename": "passkeys.passkey.refuse_enrolled_user_merge",
		"after_rename": "passkeys.passkey.rename_user_artifacts",
		# Called by db_set: refuses the forced-reset key core's password sign-in mints for a
		# user a passkey is required of.
		"before_change": "passkeys.auth_hooks.guard_reset_key_on_password_login",
	},
	"System Settings": {
		# Reverse halves of the Passkey Settings floors: refuse enable_two_factor_auth
		# 1→0 while passkey_as_second_factor is on, and disable_user_pass_login 0→1
		# while it is the only passkey mode.
		"validate": "passkeys.auth_hooks.guard_system_settings",
	},
}
