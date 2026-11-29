# AAGUID provider map — vendored snapshot

`passkeys/public/aaguid-map.json` maps authenticator AAGUIDs to human provider
names ("Apple Passwords", "Google Password Manager", "YubiKey 5 Series", …).
It powers two display surfaces and nothing else:

- the provider name on management cards (served to the browser at
  `/assets/passkeys/aaguid-map.json`; the server also resolves it into the
  `provider` field of `list_credentials`). Desk and the `/passkeys` page request
  the file with the app version as a query string (`?v=16.0.9`), so after an app update the
  browser fetches the new snapshot instead of an asset it cached, and
- the default label a new credential gets when the user doesn't name it.

**Display only, never policy.** An AAGUID is authenticator-asserted and — under
`attestation="none"` — unverified. A zero, empty, or unmapped AAGUID is a
normal state (Safari ships all zeros): cards leave out the provider name, default
labels fall back to "Device passkey" / "Passkey", nothing errors. An empty or
missing snapshot degrades the same way, so a failed refresh can never break
login or management.

## Source and license

The snapshot is `combined_aaguid.json` from the community
[passkey-authenticator-aaguids](https://github.com/passkeydeveloper/passkey-authenticator-aaguids)
repository (MIT license) — the maintainers' curated passkey-provider list
merged with the FIDO Alliance Metadata Service (MDS) entries for security
keys. Attribution and upstream provenance also ride in the file's own `_meta`
key (the server loader skips underscore-prefixed keys; the client only reads string or `name` values, so `_meta` never resolves either).

The file's `_meta` block records the upstream commit, its date and the entry count.

## The strip transform

Upstream entries carry base64 `icon_light` / `icon_dark` SVG blobs (~6.8 MB
total). Neither the cards nor the server use icons, so the vendored file keeps
only the name per AAGUID — a flat `{ "<lowercase-aaguid>": "<name>" }` object
(~28 KB) plus the `_meta` provenance block. Keys are lowercased and sorted for
stable diffs; entries without a name are dropped.

A name is display text, not a description. The transform cuts everything from the
first `http://` or `https://` on, with the punctuation before it, and cuts a name
still longer than 120 characters at the last whole word, ending it with "…". Some
upstream entries are a sentence with a product link; they become the product name.

## Refreshing the snapshot (each app release)

`.github/helper/aaguid_freshness.sh` fails while upstream has a change that this snapshot has
lacked for more than 30 days. The release steps in `CONTRIBUTING.md` run it before the release
branches are pushed, and their CI (`version-15`, `version-16`) runs it again. Nothing checks between
releases. From the repo root:

```bash
python3 scripts/refresh_aaguid_map.py
```

It reads the newest upstream commit that changed `combined_aaguid.json`, applies the transform
above and rewrites the snapshot with its `_meta` block. Give it an upstream commit to rebuild that
commit's snapshot instead. Then eyeball the diff (names only — no icons, no URLs, nothing
that isn't a product name), and run the test suites. The node test asserts the
file's shape (lowercase-UUID keys, non-empty string names, every name within the
rule above); the server tests assert known/unknown lookups still resolve correctly.

Upstream regenerates monthly from the MDS, so refreshing once per app release
is the intended cadence — a stale snapshot only means a new authenticator's card
shows no provider name until the next release.
