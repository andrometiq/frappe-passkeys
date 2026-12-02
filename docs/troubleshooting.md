# Troubleshooting

Find the message you see. Each one says what it means and what to do.

## Signing in

### No passkey was used. Try again, or use one of the other ways to sign in on this page.

The passkey prompt closed without one: it was cancelled or timed out, or this device has no passkey
for this site.

Try again. Is your passkey on your phone? Pick the phone option in the prompt and scan the QR code.
In Chrome, the first try may show only the passkeys saved on this device; the next one has the phone
option. No passkey yet? Sign in with your password and [add one](using-passkeys.md#add-a-passkey).

### That passkey didn't work here — it may have been removed. Sign in another way on this page, then add a new passkey.

The site doesn't know this passkey any more, usually because it was removed from **My Passkeys**.
Your device still offers it.

Sign in another way and add a new passkey. If your device keeps offering the old one, delete it there.

### This passkey was made for another address and doesn't work on this site.

The site's passkey address (its [RP ID](glossary.md#rp-id)) changed after you added this passkey.

Sign in with your password, open **My Passkeys** and click **Add a passkey for this site**.
Administrators: see [Changing the RP ID](operations.md#changing-the-rp-id-or-moving-domains); the old
passkeys work again if the RP ID is changed back.

### This device can't use passkeys yet — sign in with your password instead.

When adding a passkey it reads **This browser can't create passkeys.** The browser has no passkey
support ([check yours](https://passkeys.dev/device-support/)), or the site is open at an address
passkeys don't cover, such as an IP address.

Update the browser or use another device, and open the site at its usual address.

### Couldn't use a passkey — sign in another way.

The sign-in failed, and the page doesn't say why. If it shows as soon as you click
**Sign in with a passkey**, before any passkey prompt opens, the page couldn't start a passkey
sign-in: the fault is in the site or the connection, not in your passkey.

Try once more. If it keeps failing, sign in with your password and tell your administrator; don't
remove your passkey, which won't fix it. Administrators: look in **Error Log** for titles starting
`passkeys:`; rows appear after up to 15 minutes, once the scheduler runs.
A `request host not in configured origins` warning in `logs/passkeys.log` (not Error Log) means
the site was opened at an address passkeys don't cover (see [Passkey Settings](#passkey-settings) below).

### Too many attempts. Wait a moment, then try again.

Also **Too many attempts. Try again later.** and **You've hit the rate limit. Please try again
shortly.** There were too many tries from your account or your network. People in one office often
share one internet address, and so share the sign-in limit.

Wait a few minutes and try again.

**Too many attempts. Please try again later.** shows when you confirm with your password: your
account had 5 wrong passwords in a row there or while finishing a passkey's setup. Those password
checks stop for up to 15 minutes from the first wrong try. Confirming with a passkey still works.

### Verifying took too long. Try again.

The site didn't answer within 30 seconds while it checked your passkey or password, so the page
stopped waiting. If this browser was already signed in by then, the page takes you in.

Try again. If it keeps happening, tell your administrator. Administrators: look for slow requests
to `verify_second_factor` or `complete_uv_setup` in the web server logs.

### Please setup default outgoing Email Account from Tools > Email Account

Frappe's message, at sign-in, for a user whose password has expired (System Settings **Force User
to Reset Password**). From Frappe 16.36 the reset link is emailed, so this step needs an outgoing
Email Account, as Frappe's own sign-in does.

Administrators: set up an outgoing Email Account, then have the user sign in again.

### One more step for this passkey

This passkey was added without a fingerprint, face, PIN or screen-lock check, so it can't sign in
on its own yet.

Enter your password once. After that the passkey works by itself.

### We've recorded that you can't set up a passkey on this device. Ask your administrator what to do next, or try again on a device with a fingerprint, face or screen lock.

Your organization requires a passkey and you chose **Contact administrator**: either your skips are
used up, or the site uses *Block + Notify Admin* and this device can't create a passkey.

Click **Try again** and use your phone (pick the phone option and scan the QR code),
or wait for your administrator. Administrators: on the user's **User** form, in the **Passkeys**
section, click **Reset skips** or **Exempt from the passkey requirement**
([details](recovery.md#the-enrollment-prompt-blocks-a-user)). For a device that can't create a
passkey, **Reset skips** doesn't help; use **Exempt from the passkey requirement**, or have them add
one on another device or a security key.

### This account requires a passkey after the password. Please sign in from the passkey login form.

Your account needs a passkey as well as the password, and this sign-in didn't go through the passkey
step. It also shows when your password has expired and the site makes you reset it at sign-in: the
reset starts only after the passkey, and on Frappe v16 a verification code doesn't start it.

Sign in from the site's login page with your password and then your passkey. Without your passkey,
reset the password with **Forgot Password**.

## Managing passkeys

### This device already has a passkey for this account.

Nothing is wrong: this device or password manager already holds one for you.

To add a second, use another device or a security key
([how](using-passkeys.md#add-a-second-passkey)).

### This is your only passkey and passkey-only sign-in is on for your account…

Removing it would lock you out.

Add another passkey first, or turn off **Passkey-only sign-in**. If the message names
**Disable Username/Password Login** instead, password sign-in is off for the whole site: add another
passkey first.

## Passkey Settings

### The Passkeys app's files didn't load in this browser, so passkeys can't be turned on here (you can still turn them off)…

The browser didn't get the app's scripts. The tab may predate the install, or the server isn't
serving the app's files. Turning passkeys off still saves, so you can back out of a setup that
doesn't load.

Reload the page. If the message stays, run `bench build --app passkeys`, then `bench restart`. On
Frappe Cloud, deploy the bench again. Wait a minute, then reload.

### No Relying Party ID can be resolved…

Also **Cannot enable passkeys: no Relying Party ID resolves…** when you save, and **Passkeys are
off on this site: no RP ID resolves.** in Desk. The app can't tell which domain passkeys belong to.

Set the site's address, wait a minute, then save again:

```bash
bench --site <site> set-config host_name https://erp.example.com
```

Or enter **Passkey RP ID** on the **Relying Party** tab. A `host_name` that is an IP address
(`http://10.0.0.5`), a bracketed address, or has a tab inside, a backslash before its path or a port
that isn't a number gives no RP ID: set it to the site's domain, or enter the RP ID. So does a host with `ß`, `ς` or a
zero-width joiner unless it is written in its `xn--` form. Spaces around the value and one trailing
slash are tolerated: `example.com /` is `https://example.com`.

A `host_name` with a path or a user name (`https://erp.example.com/desk`) still gives its host as the
RP ID, but isn't a site address, so its origin isn't trusted: with no **Passkey Origins** line,
saving with a login mode on is refused with **Configure at least one exact passkey origin…** and
passkeys are off. Set `host_name` to the bare address (`https://erp.example.com`), or list that
address under **Passkey Origins**.

While passkeys are off, the passkey requirement is paused and **Passkey-only sign-in** and
**Passkey as Second Factor** stop applying: those users sign in with their password (and core's
two-factor code where it applies) until passkeys work again.

### Passkeys are off on this site: the saved Passkey RP ID isn't a host name…

Also **Passkeys are off on this site: the Passkey RP ID isn't a host name.** in the security posture,
and **Passkey RP ID must be a bare host name…** when you save with a login mode on. The stored RP ID
is an IP address, ends in a number, has a wildcard or other punctuation, or has `ß`, `ς` or a
zero-width joiner. It may have been saved before an upgrade that made the rule stricter.

On the **Relying Party** tab, enter the host name passkeys belong to, such as `example.com` (a name
with `ß`, `ς` or a zero-width joiner in its `xn--` form), or clear the field to use the host of
`host_name`, then save. With a login mode on, no other change to Passkey Settings saves until
then; turning both login modes off still saves. Until it is fixed, passkeys are off, as above.

### This site's address … isn't covered by the RP ID …

Also **Passkeys are off on this site: its address … isn't covered by the RP ID …** (Desk and the
security posture): the site's `host_name` is outside the RP ID. Set `host_name` to an address that is
the RP ID or a subdomain of it (then wait a minute), or change **Passkey RP ID** to cover it, which
makes passkeys made for the old RP ID [stale](glossary.md#stale-passkey).

**The resolved RP ID / origins do not match this site's current host…** (Passkey Settings) is about
the address this browser has open, often an IP address or a second domain: open the site at its
usual address, or, if that address is right and inside the RP ID, add it to **Passkey Origins**.
