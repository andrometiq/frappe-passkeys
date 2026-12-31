# Recovery — getting locked-out users and admins back in

Every procedure here assumes a **System Manager** can sign in and fixes the affected
account in Desk. Recover one account at a time. Do not turn a
site-wide protection off to get one person in. Before you change anyone's sign-in,
verify the requester's identity out of band: a lockout story is also how an attacker
talks an admin into lowering the defences.

If no System Manager can sign in, go to
[No System Manager can sign in](#no-system-manager-can-sign-in).

## The Desk actions used below

- **Disable a lost passkey.** Open the user's **User** record → **Passkeys** section, click
  **Disable** on the lost passkey and confirm. Or open **WebAuthn Credential**, filter **User** to
  the account, open the lost credential, untick **Enabled**, and save. A disabled
  credential can no longer sign in and no longer counts for the passkey second
  factor or for enforcement. Disabling a passkey also signs its owner out: everywhere when
  it's another user's, everywhere but the session you're using when it's your own. A stolen
  device that is still signed in loses its session too. If the sign-out can't be completed (for
  example, the site cache can't be reached), Desk warns that some of the owner's sessions may still
  be signed in and the System Managers get an email: clear the site cache once it can be reached.
  If someone may be using the account right now, also follow
  [Someone may be using the account right now](#someone-may-be-using-the-account-right-now).
  Prefer disabling to deleting: the row stays for investigation. The owner is emailed when
  **Notify on Passkey Changes** is on. Desk confirms the save with "… is disabled and can't be
  used to sign in." If outgoing email is unconfigured, the email failure is recorded in Error Log as
  `passkeys: change-notification email failed`; the Activity Log is written independently. The
  form refuses to disable the user's last usable credential while their **Passkey-only
  sign-in** is on, or while System Settings → **Disable Username/Password Login**
  is on. Clear the per-user flag first; the site-wide case is
  [its own scenario](#password-login-is-disabled-site-wide).
- **Sign a user out everywhere.** Disabling or deleting another user's passkey already does
  this. Without touching a passkey, open the user's **User**
  record, untick **Enabled** and save; Frappe ends that user's sessions. Tick **Enabled**
  again and save when they may sign back in. On version-16 and later, disabling also unticks
  **Send Notifications For Email Threads**, **Send Me A Copy of Outgoing Emails** and
  **Allowed In Mentions**; restore them to what they were. Administrator cannot be disabled; for
  it, or to keep an account enabled, run
  `frappe.sessions.clear_sessions(user="user@example.com", force=True)` in the
  [console](#console-access) instead (it commits on its own); a User disabled from the
  console keeps its sessions. Each of these but the passkey sign-out ends up to the 100 most
  recently active sessions at a time (the passkey sign-out ends them all); for an account that
  might have more, run the console line again until
  `frappe.db.count("Sessions", {"user": "user@example.com"})` returns 0. If someone
  may be using the account right now, follow
  [Someone may be using the account right now](#someone-may-be-using-the-account-right-now).
- **Turn off Passkey-only sign-in.** Open the user's **User** record → **Passkeys** section, click
  **Allow password sign-in again** and confirm. Or open **WebAuthn User Handle**, open the user's
  row, untick **Passkey-only sign-in**, and save. Clearing is always allowed and is recorded in the
  Activity Log (`passkeys:passkey_only_cleared`). The user's own
  switch at `/passkeys` needs a fresh passkey confirmation, so a user who has lost
  every passkey cannot clear it themselves. Clearing it does not create a password;
  the user signs in with whatever other method their account already has.
- **Create a passkey setup link.** Open the user's **User** record → **Passkeys** section, click
  **Create a passkey setup link** and confirm with your own passkey. Give the user the link yourself,
  over a channel you trust. It works once, for 30 minutes, and only adds a passkey: it signs nobody
  in and opens nothing else. The user is emailed that a link was made (without the link), you are
  emailed when it is used, and so is the address in **Also tell this address**; the Activity Log has
  `passkeys:setup_link_created` and `passkeys:setup_link_used`. There is no link for Administrator.
- **Exempt a user from the enrollment prompt.** Open the user's **User** form →
  **Passkeys** section, click **Exempt from the passkey requirement** and confirm. **Reset
  skips** in the same section gives them their **Skips allowed** budget again.
  **Remove the exemption** makes them covered again. These buttons show while
  a passkey is required from someone.

Once the user is back in, they enroll a replacement from **User → Passkeys** or
`/passkeys` and test a fresh sign-in. Turn **Passkey-only sign-in** back on only after
they hold at least two working passkeys.

---

## A user lost their passkey

This covers passwordless sign-in, **Passkey-only sign-in**, and a lost passkey second
factor. It assumes **Allow OTP Fallback for Passkey Second Factor** is off. It is on by default:
then a user whose roles require two-factor authentication can finish with a one-time code and sign
in without the lost passkey. Still disable the lost passkey. If it is off, leave it off: don't turn
it on to get one user in.

If the device may be in someone else's hands (stolen, or lost while signed in), disable the
lost passkey straight away. That signs the user out, so a session left open on that device ends
too: everywhere when you disable it, everywhere but the session in use when the user removes it
themselves. If someone may be using the device right now, also follow
[Someone may be using the account right now](#someone-may-be-using-the-account-right-now).

1. If the user still has another working passkey, they sign in with it. Then disable
   the lost one: that signs them out everywhere, and they sign in again with the working one.
2. If they sign in only with a passkey (their own switch, or
   [by role](configuration.md#passkey-only-sign-in-by-role)), use a **setup link**: it brings them back
   without opening their password again. Create the link, let them add the new passkey and sign in
   with it, then disable the lost one. If the device was stolen, disable the lost passkey first;
   from then until the new one is added, their password signs them in.
   Without a passkey of your own you can't create a link: turn off **Passkey-only sign-in** for them
   instead, and go on with step 3.
3. Disable each lost passkey.
4. The user signs in again:

   | After step 3 | Their next sign-in |
   |---|---|
   | No usable passkey, **Passkey as Second Factor** on | Password, then core's one-time code if one of their roles requires Two Factor Authentication; otherwise the password alone. |
   | No usable passkey, **Login with Passkey** only | Their account's other method: password, email link, social login or LDAP. |
   | Any usable credential left, **Passkey as Second Factor** on | Still asked for a passkey after the password, even if that credential is physically lost. Disable it too. |

5. They enroll a replacement and test it.

Resetting the user's core two-factor setup does not help while a usable credential
remains: the passkey rule still applies.

If the site's **Maximum Passkeys per User** blocks the replacement, delete obsolete
disabled rows for that user after noting what you need for the record: disabled rows
still count toward the cap.

## Someone may be using the account right now

Revoking a passkey ends its owner's sessions for good: a session ended that way can't be used
again. If you believe someone is using the account right now (a stolen device, a sign-in you
don't recognise), do all of these, in order:

1. Disable every passkey they may hold, as under [the Desk actions](#the-desk-actions-used-below).
2. Untick **Enabled** on the user's **User** record and save. Keep it off until the device is
   dealt with. For an account that may have more than 100 sessions, also run the console line
   from [the Desk actions](#the-desk-actions-used-below) until
   `frappe.db.count("Sessions", {"user": "user@example.com"})` returns 0.
3. Clear the site cache: `bench --site <site> clear-cache`, or `frappe.clear_cache()` in the
   [console](#console-access). Other users stay signed in. Clearing the cache doesn't end a
   session the app couldn't end (Error Log `passkeys: ending a session failed`,
   `passkeys: sign-out failed` or `passkeys: sign-out stopped at its round limit`): run the console
   line from step 2 until its count returns 0.
4. If the account has no passkey you could disable, or it is still in use after step 3, take the
   site offline: stop its web workers, or turn on maintenance mode
   (`bench --site <site> set-maintenance-mode on`, with `allow_reads_during_maintenance` off in the
   site config) and wait a minute or two so every worker has picked it up. Then clear the cache
   again and bring the site back (start the workers, or
   `bench --site <site> set-maintenance-mode off`).
5. If the password may be known, set a new one on the **User** record (**Change Password** →
   **Set New Password**). Revoke their API access: if the user has an API key, **Generate Keys** on
   the **User** record replaces the API secret; their **OAuth Bearer Token** rows get **Status**
   Revoked (see [API keys and OAuth tokens](security.md#api-keys-and-oauth-tokens)).
6. Tick **Enabled** again only after that, and restore the fields listed under
   [the Desk actions](#the-desk-actions-used-below).

Administrator's User can't be disabled, so for Administrator change the password and the API
secret first (step 5). Then disable its passkeys, run
`frappe.sessions.clear_sessions(user="Administrator", force=True)` in the
[console](#console-access) instead of step 2 (again until
`frappe.db.count("Sessions", {"user": "Administrator"})` returns 0), then do steps 3 and 4.

## The enrollment prompt blocks a user

Symptom: after sign-in, "Add a passkey to your account" will not go away. This is a
prompt after login, not a failed sign-in, but **Block + Notify Admin** can still keep someone out
of the app. Pick the least drastic step that fits:

1. **They said "I can't set one up here."** With the default *Device cannot create a passkey*
   (**Degrade to Nudge**) the button closes the prompt and lets them in without emailing the
   System Managers; the prompt comes back the next time Desk loads. It is recorded in the Activity
   Log as `passkeys:enforce_incapable_device`; filter on it to see who is getting past the prompt
   without a passkey. A device the browser reports as unable gets a dismissible nudge instead, with
   no record. Only **Block + Notify Admin** keeps the gate up; there the button
   reads **Contact administrator**, because clicking it emails the System Managers.
2. Help the user enroll on a capable device or with a security key.
3. If they need more time, **Reset skips** on their **User → Passkeys** section. It restores their
   full **Skips allowed** budget, so the prompt offers "Remind me later" again. A budget of zero
   still gives no deferral. Under *Block + Notify Admin*, a device that can't create a passkey stays
   blocked however many skips are left: exempt the user or have them use another device or a
   security key.
4. If they cannot enroll, **Exempt from the passkey requirement** there. The exemption is stored
   per user, not as a role, so a Role Profile can't undo it. The user takes the **Everyone else**
   rung at once, including a System Manager covered by *Always require a passkey from System
   Managers*. Remove the exemption once they have enrolled. Each exemption, removal and skips reset
   is recorded in the Activity Log ([Operations](operations.md#monitoring-the-risk-events)).
5. If a whole non-privileged group is caught wrongly, set **Also require a passkey from** to *Selected
   roles* and list **Roles** in Passkey Settings. It takes effect at the next sign-in; System
   Managers stay covered while *Always require a passkey from System Managers* is on.

There is no role-wide exemption setting. If every System Manager is stuck in the prompt, see
[No System Manager can sign in](#no-system-manager-can-sign-in); lifting the requirement for the
whole site is its last resort, not a way to let one user through.

## Password login is disabled site-wide

Symptom: password sign-in returns "Login with username and password is not allowed."
System Settings → **Disable Username/Password Login** is on. This setting has no
Administrator exemption. It does not block **Login with Passkey**, email link, social
login or LDAP.

1. A user with another working passkey signs in with it; disable the lost one. They sign in
   again with the working one.
2. A user who is still signed in somewhere enrolls a replacement first, then you
   disable the lost one. They sign in again with the replacement.
3. A user with no passkey and no other sign-in method cannot get in while the setting
   is on, and the form refuses to disable their last usable credential. There is no per-user
   override. Reopening password sign-in is site-wide: see
   [Last resort](#last-resort--at-your-own-risk).

Disabling the lost passkey signs the user out (everywhere but the session in use when it's
your own), so a stolen device that is still signed in loses its session too. If someone may be
using the device right now, also follow
[Someone may be using the account right now](#someone-may-be-using-the-account-right-now).

## Passkeys fail after a restore or host change

Symptoms include grey cards saying “Made for …, doesn't work on this site”, a site-off notice,
or a System Manager's RP-scope alert. Off-state login discovery returns disabled without writing
an Error Log; requests to an untrusted host are refused and logged to `logs/passkeys.log`.

1. A System Manager opens **Passkey Settings → Relying Party** and checks `host_name`, RP ID and
   exact origins. If the change was accidental, restore the original RP and origins: retained,
   enabled passkeys work again. After changing `host_name`, wait a minute before you save. For an
   intentional move, follow the [domain-change runbook](operations.md#changing-the-rp-id-or-moving-domains) and enroll new keys.
2. Stale-only users can sign in with their password and core OTP where required; the passkey-only
   flag stays stored but does not veto them. It applies again once a usable passkey exists.
   Site-wide **Disable Username/Password Login** is never bypassed. An enforcement exemption or
   a skips reset only helps the enrollment prompt; it does not restore a disabled sign-in method.
3. If stale rows fill the cap, the user removes them after management re-authentication. If they
   cannot obtain that window (for example an SSO-only account), a System Manager filters
   **WebAuthn Credential** by **User** and **RP ID** and removes stale rows for them. Alternatively,
   **Passkey Settings → Remove stale passkeys** removes stale, unflagged rows site-wide, including
   disabled ones; flagged rows remain for individual review. Usual owner notifications apply.
   Bulk removal is refused while the site has no operational RP; fix that first.
4. The user enrolls a new passkey and tests a fresh sign-in. If their skips are used up, use
   **Reset skips** or a temporary per-user exemption. If no sign-in method
   survives, use [site-wide password-disable recovery](#password-login-is-disabled-site-wide);
   if no manager can get in, [recover one manager](#no-system-manager-can-sign-in) first.

The same recovery is needed if a simultaneous RP change and credential delete/disable removes
what would have been the user's last usable key while site-wide password login is disabled.
A manager cannot enroll a private key on the user's behalf: restore access so the user can enroll.
Do not rewrite a credential's stored RP ID or assign today's RP to a blank value.

A restore can resurrect credentials revoked after the backup. Review restored credentials;
do not routinely switch login modes off or clear all passkey-only flags.

## Two Factor Authentication will not turn off

Symptom: saving System Settings with **Enable Two Factor Auth** unticked fails with
"Cannot disable Two Factor Authentication…". **Passkey as Second Factor** needs core
two-factor authentication as its backstop, so the save is refused on purpose. This is
a policy change, not a lockout. If you really mean to retire the passkey second
factor, untick **Passkey as Second Factor** in **Passkey Settings** first, then turn
core two-factor authentication off.

To restore the pair, enable core two-factor authentication first, then **Passkey as
Second Factor**. Core's System Settings save also enables two-factor authentication on
role **All**. Review that role and users' OTP setup before their next password sign-in;
re-enabling does not restore your previous role selection.

---

## No System Manager can sign in

Try these in order. As soon as one System Manager can reach Desk, fix everyone else
with the procedures above.

**1. Sign in as Administrator.** Administrator is exempt from **Passkey-only sign-in**.
Its password works when both are true:

- System Settings → **Disable Username/Password Login** is off;
- Administrator has no usable **WebAuthn Credential** while **Passkey as Second
  Factor** is on. An enrolled Administrator completes the passkey step like anyone else.

`bench --site <site> set-admin-password` replaces a forgotten Administrator password;
it does not bypass either condition. With shell access to the bench,
`bench --site <site> browse --user Administrator` opens Desk already signed in as
Administrator. Neither turns Administrator's password off; see
[Hardening Administrator](security.md#hardening-administrator).

**2. Make a trusted user a System Manager.** Pick an existing, enabled user who can
still sign in, and confirm out of band that they should hold the role. In the
[console](#console-access):

```python
frappe.get_doc("User", "user@example.com").add_roles("System Manager")
frappe.db.commit()
```

They sign in as usual and fix the affected accounts in Desk. Remove the role afterwards
if it was only for the recovery. (`bench add-system-manager` creates a *new* user; it
does not grant the role to an existing one. For an existing email, use the `add_roles`
block above.)

**3. Restore one System Manager's own account.** Use this only when nobody who can sign
in should receive the role. It clears that one account's **Passkey-only sign-in** and
disables its passkeys, so its password sign-in works again. Don't run it while
**Disable Username/Password Login** is on: password sign-in stays refused, and it still disables all
of the account's passkeys, which the form refuses to do then. Use
[Last resort](#last-resort--at-your-own-risk) first.

```python
user = "user@example.com"
handle = frappe.db.get_value("WebAuthn User Handle", {"user": user})
if handle:
    frappe.db.set_value("WebAuthn User Handle", handle, "passkey_only_login", 0)
for name in frappe.get_all(
    "WebAuthn Credential", filters={"user": user, "enabled": 1}, pluck="name"
):
    frappe.db.set_value("WebAuthn Credential", name, "enabled", 0)
frappe.db.commit()
```

These raw writes skip the app's hooks: the owner gets no change email, no Activity Log row is
written (`passkeys:passkey_disabled`, `passkeys:passkey_only_cleared`), and **the account's
sessions are not ended**. Tell the owner through a trusted channel. If a device of this account may
be in someone else's hands, also run `frappe.sessions.clear_sessions(user=user, force=True)` until
`frappe.db.count("Sessions", {"user": user})` returns 0, then `frappe.clear_cache()`.
They sign in with their password (and core's one-time code if their role requires it)
and enroll a new passkey.

If the enrollment prompt then blocks that manager, exempt just that account:

```python
from passkeys import boot

boot.set_exempt("user@example.com", True)
frappe.db.commit()
```

Run from the console, this writes no Activity Log row; note it in your incident record.

Remove it from **User → Passkeys** once they have enrolled.

**4.** Only if none of this gives you one working System Manager, go to
[Last resort](#last-resort--at-your-own-risk).

## Console access

From the bench directory:

```bash
bench --site <site> console
```

Run the Python blocks there after replacing the placeholders. Raw `frappe.db` writes
skip the app's form guards, which is why they work when a guard is what locks you out.
Note the original values before you change anything, so you can put them back.

---

## Last resort — at your own risk

Each step here turns a control off for **the whole site**, not for one account. For
that window the site is not protected by it. Be sure the request is genuine and not
part of a planned attack that depends on an admin lowering the defences, and verify
the requester's identity out of band first. Make only the one change you need, get
one System Manager in, and turn the control back on straight away.

**Password sign-in is refused site-wide and no account can be restored another way.**

```python
frappe.db.set_single_value("System Settings", "disable_user_pass_login", 0)
frappe.db.commit()
frappe.clear_cache()
```

This does not clear anyone's **Passkey-only sign-in** or passkey second factor; restore
one manager with [step 3](#no-system-manager-can-sign-in), then fix the rest in Desk.
Turn it back on (tick **Disable Username/Password Login** in System Settings) only
after everyone who must keep access, Administrator included, has a working passkey.

**The enrollment prompt blocks every System Manager** and exempting one account did not
work:

```bash
bench --site <site> execute passkeys.recovery.disable_enforcement
```

This sets **Also require a passkey from** to *No one* and unticks **Always require a passkey
from System Managers**; nothing else changes. Turn them back on in **Passkey Settings →
Enrollment**.

**The passkey second factor itself must come off**, because no account can be restored
another way:

```python
frappe.db.set_single_value("Passkey Settings", "passkey_as_second_factor", 0)
frappe.db.commit()
frappe.clear_cache()
```

Enrolled users lose the passkey step site-wide; core two-factor authentication still
applies. If **Login with Passkey** is off, this leaves no passkey sign-in at all, and everyone with
**Passkey-only sign-in** on (Administrator aside) can't sign in until their flag is cleared. The
Passkey Settings form refuses this save for that reason; the console write skips the check. Before
running it, list them with
`frappe.get_all("WebAuthn User Handle", filters={"passkey_only_login": 1}, pluck="user")` and clear
each flag on its **WebAuthn User Handle** record (the User form's **Passkeys** section is hidden
while no passkey mode is on). Turn **Passkey as Second Factor** back on in **Passkey Settings** as
soon as one manager is in.

---

## Removing the app

Uninstalling is not a recovery step. If passkeys should be gone for good, recover a
System Manager first, then follow [Uninstall](install.md#uninstall): it lists the
lockout guards and the credential export it writes.

When removal or disabling of the last usable passkey is refused, follow the setting named in
the error. A per-user **Passkey-only sign-in** refusal requires changing that user's flag or adding
another usable passkey. A site-wide **Disable Username/Password Login** refusal requires adding
another usable passkey or turning off **Disable Username/Password Login** in **System Settings**. Clearing the per-user
flag alone does not remove the site-wide restriction.
