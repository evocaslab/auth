---
id: 0003-passkeys-on-several-hosts
status: proposed
date: 2026-12-08
reopen_when: several apps start to share one account and credential store, one app needs one passkey on unrelated domains, or browsers change the RP ID or related origin rules
---

# 0003: Passkeys on more than one host: a set of relying parties, the RP ID stored per credential

## Context

An app may be reached at several hosts (`app-a.example.com`, a private-network name, `localhost` in development). A
browser allows an RP ID only if it equals the page's domain or is a registrable domain suffix of it, so never a public
suffix (`com`, `co.uk`, `github.io`); the scheme is `https` (or `http` on `localhost`) and the port is not restricted.
A credential works only with the RP ID it was registered with. A page on an unrelated host gets a `SecurityError`.

What the code does today:

- `RelyingParty` holds one RP ID and a list of origins (`src/webauthn.rs:576-579`).
- `new` checks domain syntax only, not the public suffix list: `com` passes here, fails in the browser (`:589-604`).
- Origins match exactly, with no subdomain or port wildcard (`:635-649`). `with_origins` accepts any origin, also one
  outside the RP ID (`:613-633`); `readiness::check` reports that as `OriginOutsideRpId` (`src/readiness.rs:193-218`).
- `Credential` does not record its RP ID (`src/webauthn.rs:119-140`). Exclusion and allow lists hold every key of the
  user (`:708-713`, `:930-954`).
- The app owns the tables (`:166-217`), so two apps share no credentials unless they share a store.
- `second_factor::Enrolled` counts WebAuthn keys without regard to host (`src/second_factor.rs:56-69`).

## Considered options

| Option | Gains | Costs and risks |
| --- | --- | --- |
| 1. One parent RP ID (`example.com`) for all apps | subdomains need no table | every subdomain can ask for every passkey; no shared sign-in without a shared store; keys under another RP ID are enrolled again; no help for unrelated hosts |
| 2. Host-to-relying-party set, RP ID stored per credential | any host; narrow scope; existing keys keep working | one passkey per RP ID; a schema column and a breaking release |
| 3. Related Origin Requests | one passkey on unrelated domains | browser-version floor, a public well-known file, label limit |
| 4. One public host only | no code | the other hosts have no phishing-resistant factor |

### What a shared parent RP ID costs

The browser, not the script, writes `origin` into the signed client data. With an exact allowlist, a server refuses an
assertion made on an unlisted subdomain, or on a sibling app's origin that its own list does not name. The allowlist
does **not** stop a compromised or untrusted subdomain from:

- showing a genuine passkey prompt for `example.com` and receiving the credential id and user handle;
- calling `create()` with the same RP ID and that user handle: an authenticator keeps one discoverable credential per
  (RP ID, user handle), so an approving user overwrites the real passkey (loss of access, not takeover);
- calling `signalUnknownCredential` for a credential id it knows, which asks authenticators to remove the passkey.

W3C WebAuthn 13.4.8 says that code on an origin within the credential's scope can invalidate WebAuthn's guarantees, and
that untrusted code must not be served on allowed subdomains. A random handle per app is not an isolation boundary, and
an `app` claim in a session does not change what the browser permits.

It also gives less than it seems. With separate stores, app B does not know the key registered in app A: the account
picker may offer it and `finish_passwordless` answers `UnknownCredential`. An app that then calls
`signalUnknownCredential` would remove app A's valid passkey.

### Related Origin Requests today

Level 3 (Recommendation of 25 August 2026) defines `https://<rp id>/.well-known/webauthn`. Clients must support at
least five registrable origin labels (`example.com` and `example.de` share one); Chrome's limit is five. Supported by
Chrome and Edge 128, Safari 18 and Firefox 152 (June 2026); older browsers throw `SecurityError`. It does not help a
host that cannot reach the RP ID's well-known file, and it adds an outside dependency to each ceremony.

## Decision

Option 2 is the mechanism. The scope rule: **an RP ID is the narrowest domain that covers the hosts of one app with one
credential store.**

- One host: the RP ID is that host.
- `a.example.com` and `admin.a.example.com`: one entry, RP ID `a.example.com`, both origins listed.
- Hosts with no common registrable suffix: one entry each; the user registers a passkey at each.
- Never a parent shared by separate apps, or one under which others serve content.
- Option 3 is not built now. Option 4 needs no mode of its own: a set with one entry.

### API

- `RelyingPartySet`: entries of (hosts, `RelyingParty`), built at startup; a host in two entries is a startup error.
  `for_host(host) -> Result<&RelyingParty>` compares the lower-cased host without port by equality, never by suffix.
  The app passes the host it trusts (behind a proxy, only a forwarded header that its own proxy sets).
- `Credential.rp_id: String`, set at registration. Exclusion, allow list and both finishers use only keys of the current
  RP ID. A pending ceremony records the RP ID and is refused by another one.
- `Enrolled.webauthn_elsewhere`: keys of other RP IDs. `webauthn` and `passkeys` count the current one. `has_primary`
  includes both; `factors` offers `WebAuthn` only for `webauthn`. Without this, an app that filters its count would
  treat an enrolled user as not enrolled on the second host and skip the second factor.

### Errors

- `Error::UnknownHost`: no entry for the host. No ceremony is stored. The app answers with a client error (not a 500)
  and "Passkeys are not available at this address. Open the app at its main address." It may link its one public URL;
  it does not list the other configured hosts, which may be private. The log gets the refused host, escaped.
- `Error::NoCredentialForHost`: the user has keys, none for this RP ID. Offer TOTP, a recovery code or the main address.
- `PasswordlessError::OtherRelyingParty`: for logs; the user sees the same neutral message as for other refusals. The
  app must not signal this credential as unknown.

### Migration of stored credentials

1. Add a nullable `rp_id` column.
2. Before the RP ID configuration changes, fill every `NULL` with the value the app uses now (at startup, from config).
   The row cannot tell it; a wrong value fails closed.
3. Keep that value as one entry of the set. No key is enrolled again.
4. After a rollback, old code writes `NULL` rows under the old single RP ID; the same fill repairs them, if it runs
   before the configuration changes.

Changing an RP ID cannot convert a credential: it stays bound to the old one. Keep the old entry while the old keys are
needed, let a signed-in user register under the new one, then retire the old. Retiring needs a count per `rp_id` first.
A host under the old RP ID may serve either entry, but the set picks one per host, so plan such a move on its own.

### Build steps

1. Tests first: host table (case, port, unknown, suffix look-alike, duplicate), a key of another RP ID is not excluded,
   offered or accepted, a ceremony cannot change RP ID, `decide` with keys only elsewhere still challenges.
2. `Credential.rp_id` and the filters; `MemoryStore`; the three error variants.
3. `RelyingPartySet`; `readiness::check` per entry; refuse an `http` non-`localhost` origin there as now.
4. Practice tests, a property test for the host parser, README, module docs, skill, `ARCHITECTURE.md` vocabulary, and a
   CHANGELOG **Migration** line (new public fields break struct literals: next minor version).
5. Apps adopt one at a time, with a registration test per host. The key list shows each key's `rp_id`. A page maps a
   server's `UnknownHost` to the plain message; it needs no list of hosts.

## Consequences

- A compromise of one app's host does not reach another app's passkeys through the RP ID.
- A person who uses two unrelated hosts registers twice (a synced passkey provider does not merge RP IDs).
- Recovery matters more: on a newly added host a user has no key until they sign in another way and register one.
- Passwordless needs its two passkeys per RP ID.
- A later shared sign-in is a separate decision (a central identity service), not a wider RP ID.
- Until a public suffix check exists, a bad parent RP ID is found only by the browser.

## Sources

Read on 2026-12-08:

- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/): RP ID, 5.11 related origins, 5.1.10 signal methods, 6
  authenticator model, 13.4.8, 13.4.9, 14.5.5.
- [web.dev: RP ID](https://web.dev/articles/webauthn-rp-id) and
  [Related Origin Requests](https://web.dev/articles/webauthn-related-origin-requests) (Chrome's limit; its Firefox
  status, "as of January 2026", is out of date).
- [passkeys.dev device support](https://passkeys.dev/device-support/) (updated 21 September 2026).
- [Firefox 152 release notes](https://www.firefox.com/en-US/firefox/152.0/releasenotes/) and
  [bug 2010193](https://bugzilla.mozilla.org/show_bug.cgi?id=2010193) (Firefox may ask for consent).
- [WebKit: Safari 18 beta](https://webkit.org/blog/15443/news-from-wwdc24-webkit-in-safari-18-beta/).
- [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) and
  [its description](https://publicsuffix.org/learn/).

Not verified: the exact label limits of Safari and Firefox; any of this in a live browser or authenticator; how
authenticators and passkey providers act on the signal methods (the specification leaves room); the overwrite and
removal attacks are read from the specification, not reproduced.
