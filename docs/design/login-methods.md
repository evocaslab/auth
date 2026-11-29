# Login methods: guest sessions, e-mail links, OpenID Connect and what else to add (design, 2026-11-29)

Status: consultation, not built. Request (translated): "Session-scoped downgrade: guest login is interesting. What
other improvements can be useful for us? An extra option for auth is an e-mail one-time link: is it secure enough?
Is it secure enough to offer sign-in via Google and others? This must be part of the shared libraries."

It feeds three decisions for this library and the apps that use it ("consumer apps"): what a guest or reduced
session looks like at sign-in, whether and as what an e-mail link may sign someone in, and whether and how sign-in
through Google or another OpenID Connect (OIDC) provider is offered. It ends with the other improvements, ranked.

Labels: **strong** = a primary document read on the date given, **moderate** = a secondary source, a vendor document
or a read of our own code, **weak** = our own reasoning or not verified. Every source was read on 2026-11-29 unless it
says otherwise; numbers in brackets point to the Sources list.

## Answers in short

1. **Guest session: build it on the session cap, as one preset.** A "shared device" choice on the last-factor screen
   gives a session that is read-only, short (idle 15 min, absolute 2 h), carried by a browser-session cookie (no
   `Max-Age`), shown by a banner with the time left and an "End guest session" button. The owner gets an alert and
   sees it in the session list. It protects against what the cookie can do after the person walks away, not against
   a keylogger on the shared device; for that, sign in there with a phone passkey (cross-device, proximity checked).
2. **E-mail link: yes for verification and as the start of recovery; acceptable as a password replacement only when
   the required second factor still follows; never as a second factor and never as step-up.** E-mail is not an
   authenticator in NIST SP 800-63B-4 or OWASP ASVS 5, so a link proves only that someone reads the mailbox, which a
   password reset already accepts today.
3. **Google and other OIDC providers: secure enough as a first factor, on conditions**: authorization code with PKCE
   `S256`, `state`, `nonce`, the issuer checked, accounts keyed by (`iss`, `sub`), linking only from a signed-in
   session, and the app's own second factor still asked unless the provider's `amr`/`acr` proves more and the app
   chose to trust it in writing. Start with Google; add more through a self-hosted IdP, not one integration each.
4. **Next improvements, by value per effort**: a breached-password check through the Pwned Passwords range API
   (k-anonymity), the e-mail link module, the pure federation rules (link, assurance), and a new-device sign-in alert
   with a "this was not me" link. Passkey sign-in, recovery codes, step-up freshness and throttling already exist.

## What exists today

Read in the code on 2026-11-29 (moderate: our own read of `src/`, version 0.5.1).

| Need | In the library | Where |
| --- | --- | --- |
| Passkeys as a first factor (passwordless) | yes, opt-in, user verification required, needs two passkeys first | `webauthn::Passwordless`, `second_factor::MIN_PASSKEYS_FOR_PASSWORDLESS` |
| Recovery codes | yes, ten, keyed HMAC digests, single use | `recovery` |
| Step-up with freshness | yes, password, TOTP or a passkey assertion at most 60 s old; a grant with an expiry | `step_up` |
| Throttle, lockout, pending login | yes, in memory | `throttle` |
| One-time link token | the token only (256 bits, digest stored); no link flow, no purpose, no binding | `token` |
| Common-password refusal | a short built-in list; "a breached-password list is the application's job" | `password` |
| Session cap (reduced session) | not yet; designed in HQ `docs/design/session-scoped-downgrade.md`, item `B-261129-auth-session-cap-type` | none |
| Session and device list, revoke | no (each app; the session is not a library type) | none |
| Audit log, alert mail | no (each app; `Notifier` lives in the apps) | none |
| OIDC / social sign-in | no; `docs/use-cases.md` lists federation as out of scope; HQ item `B-261104-auth-s5-oidc-module` plans an `oidc` feature | none |
| E-mail link sign-in | no | none |

## 1. Guest or reduced session at sign-in

### What the standards and products say

| Claim | Label | Source |
| --- | --- | --- |
| NIST AAL2: idle timeout at most 1 h, overall reauthentication timeout at most 24 h; "successful reauthentication during a session SHALL reset both timeouts"; "When either timeout expires, the session SHALL be terminated" | strong | [1] §2, §5.2 |
| NIST says nothing about reduced or guest sessions; the timeouts are ceilings, an app may be shorter | moderate (absence in §2 and §5 as read) | [1] |
| Microsoft's guidance for public computers: do not tick "keep me signed in", sign out explicitly; its detection of shared machines is best effort | moderate (vendor blog and forum) | [2] |
| Windows Shared PC offers a guest account deleted at sign-out or after inactivity | moderate (vendor documentation, search summary) | [3] |
| A cross-device passkey sign-in (QR code plus Bluetooth proximity) keeps the credential on the phone and resists a remote phisher; a custom QR flow without the proximity check does not | moderate (FIDO working draft and vendor pages, search summary) | [4] |
| A "grant from another device" flow (OAuth device code) is a live phishing target | moderate (Microsoft threat reports, search summary) | [5] |

### Design

A guest session is a session cap (HQ design: `eff = grants ∩ cap`, the cap only narrows) plus shorter limits and a
louder UI. Nothing new in the model; three additions to the preset:

| Part | Rule | Why |
| --- | --- | --- |
| Choice | "This is a shared or borrowed device" on the last-factor screen (TOTP or passkey), off by default; the session is born capped in the same transaction | a full session never exists on that device, even for a second |
| Cap | the `read-only` preset; it mints nothing (no API key, passkey, invite, recovery codes, step-up) and cannot revoke or narrow other sessions | HQ design, answers 2 and 4 |
| Lifetime | idle 15 min, absolute 2 h, both on the server; the cookie has no `Max-Age` (a browser-session cookie), so closing the browser drops it | well inside NIST's ceilings; the numbers are our choice (weak) |
| Banner | always visible, server-rendered: "Guest session, read-only, ends at 14:30" with a live countdown and one "End guest session" button | the person sees the state; the next person sees it too |
| One tap end | the button revokes the session on the server, clears the cookie and client caches (`Clear-Site-Data: "cache", "storage"`), and shows "Guest session ended" on the sign-in page | ending must be easier than walking away |
| Owner side | a security alert ("guest session started, Firefox on Windows, ends 14:30"), a badge in the session list, revoke from there | the owner can end it from the phone |
| Sign-in method on that device | prefer the phone passkey through the browser's cross-device prompt; offer TOTP as the fallback | no password typed into a keyboard the owner does not control |

First step (small): the guest preset as data next to `read-only` in the `Cap` item (`B-261129-auth-session-cap-type`):
a `Preset::Guest` that is `read-only` plus `Limits { idle, absolute, persistent_cookie: false }`, with tests that a
guest preset is never wider than `read-only` and never longer than the app's normal limits. The banner, the button and
the alert are the first app's work (HQ item `B-261129-hq-web-read-only-session`), not the library's.

Later: option D of the HQ design (a guest session granted from a trusted, signed-in device by a QR code) only with a
proximity or same-network check, because a remote "approve this code" flow is what device-code phishing abuses [5].

## 2. E-mail one-time link ("magic link")

### What the standards say

| Claim | Label | Source |
| --- | --- | --- |
| "Email SHALL NOT be used for out-of-band authentication"; a confirmation code that validates an address or a recovery code sent by mail is not authentication | strong | [1] §3.1.3.1 |
| Account recovery by an issued recovery code sent to a confirmed e-mail address is allowed; the code is valid at most 24 h; at least two recovery addresses; "account recovery SHALL cause a notification" | strong | [1] §4.2 |
| ASVS 5: "Unsafe out-of-band authentication mechanisms such as e-mail and VOIP are not permitted" (V6.6 intro); at L3 "email is not used as either a single-factor or multi-factor authentication mechanism" (6.3.6) | strong | [6] |
| ASVS 5: out-of-band codes are "bound to the original authentication request for which they were generated" (6.6.2, L2) and rate limited against brute force (6.6.3, L2) | strong | [6] |
| ASVS 5: a password reset "does not bypass any enabled multi-factor authentication mechanisms" (6.4.3, L2) | strong | [6] |
| OWASP MFA cheat sheet on e-mail: it "relies entirely on the security of the email account, which often lacks MFA" | strong | [7] |
| Mail security products open links before the user does; one-time links get spent by them; vendors answer with a page that needs a deliberate click, or detect the scanner | moderate (vendor documents and issue threads) | [8] |
| A link bound to the browser that asked (PKCE-style verifier) fails when opened on another device; vendors accept that and document it | moderate (vendor documents) | [9] |

### The threat, in one line

A link proves "someone can read this mailbox now". Today every consumer app already accepts that for a password
reset, so a sign-in link that is still followed by the required second factor adds no new path into the account; one
that skips the second factor makes the mailbox the whole account (weak: our reasoning from [6] 6.4.3 and [7]).

### Rules for the module

| Topic | Rule |
| --- | --- |
| Token | 256 bits from `random`, only the SHA-256 digest stored (`token` as today); one live link per address and purpose, a new one replaces the old |
| Purpose | each link names one purpose: `verify_email`, `reset` (recovery start), `sign_in`, `invite`; a link for one purpose is refused for another |
| Lifetime | `sign_in` 15 min, `reset` 30 min, `verify_email` and `invite` 24 h (NIST's ceiling for mailed recovery codes is 24 h) |
| Single use | spent by one conditional `UPDATE ... WHERE digest = ? AND used_at IS NULL`; a second use is refused and audited |
| Scanners | `GET` never spends the link: it shows a page with one button; the `POST` from that button spends it. The token travels in the fragment (`#token=`), the page posts it, `Referrer-Policy: no-referrer` |
| Same-browser binding | the request that asks for a `sign_in` link sets a random binding cookie (`HttpOnly`, `Secure`, `SameSite=Strict`; its digest stored with the link). The cookie is checked on the `POST` from our own confirm page, which is same-site, so `Strict` works even when the mail was opened in webmail. The link signs in only the browser that holds that cookie |
| Another device | the mail also carries a short code (8 digits). Opened elsewhere, the link page signs nobody in and says "type the code on the device where you asked". So a session is only ever created in the browser that started; clicking a link someone else requested never approves their browser |
| Code guessing | 5 wrong codes kill the link; the code is bound to its request (ASVS 6.6.2) |
| Enumeration | one answer and one timing for known and unknown addresses ("if an account exists, we sent a link"); the mail is queued, not sent in the request |
| Rate limits | per address and per client address on the request route; a bad token or code counts in the throttle |
| Host | the link's host comes from the configured public URL, never from the request's `Host` |
| Second factor | a `sign_in` link replaces the password step only: the app then runs `second_factor::decide` exactly as after a password. It never satisfies a second factor, step-up or a factor change |
| Notification | a `reset` and a sign-in from a new device send an alert; a recovery sends one always ([1] §4.2) |

### Verdict per use

| Use | Verdict | Conditions |
| --- | --- | --- |
| Verify an e-mail address, invite | **yes** | the rules above; this is what NIST and ASVS allow ([1] §3.1.3.1) |
| Start of recovery (reset) | **yes** | the reset still asks for the second factor or a recovery code ([6] 6.4.3); no factor left: the admin reset path, with an alert |
| First factor instead of the password | **acceptable, off by default, per app** | only with `second_factor` = `required` and the second factor asked after it; same-browser binding plus the code; never for an admin account in an internet-facing app. Prefer passwordless passkeys, which are phishing resistant |
| Second factor | **no** | NIST forbids e-mail as an out-of-band authenticator ([1] §3.1.3.1), ASVS 5 forbids it ([6]) |
| Step-up before a sensitive action | **no** | step-up needs an authenticator already bound to the account ([7], [10]); the mailbox is the thing an attacker may hold |
| Sole sign-in (no second factor) | **no** for consumer apps with sensitive data | the mailbox becomes the account ([7]); conflicts with ASVS L3 6.3.6 |

## 3. Sign-in through Google and other OIDC providers

### What the standards and providers say

| Claim | Label | Source |
| --- | --- | --- |
| Authorization servers "MUST utilize exact string matching" of redirect URIs; "Public clients MUST use PKCE"; "In OpenID Connect flows, the nonce parameter provides CSRF protection"; clients SHOULD NOT use the implicit grant; ROPC "MUST NOT be used" | strong | [11] §2.1, §2.1.1, §2.1.2, §2.4 |
| With two or more authorization servers "clients MUST prevent mix-up attacks": compare the received issuer with the stored one, or use a distinct redirect URI per issuer | strong | [11] §4.4.2 |
| "the only guaranteed unique identifier for a given End-User is the combination of the iss Claim and the sub Claim"; "email ... MUST NOT be used as unique identifiers"; "an Issuer MAY re-use an email Claim Value across different End-Users" | strong | [12] §5.7 |
| `email_verified` true means the provider checked control "at the time the verification was performed" | strong | [12] §5.1 |
| `nonce`: "Clients MUST verify that the nonce Claim Value is equal to the value of the nonce parameter"; `max_age` and `acr_values` request freshness and assurance; `amr`, `acr`, `auth_time` report them | strong | [12] §2, §3.1.2.1 |
| Google: "Always use the sub field"; "Don't use the email field as a unique identifier"; validate the signature, `iss` = `https://accounts.google.com` or `accounts.google.com`, `aud` = the client id, `exp`; check `hd` to restrict to a Workspace domain; `amr` only when requested and enabled; discovery lists `S256` | strong | [13] |
| ASVS 5: "the user's identity cannot be spoofed via another supported identity provider" (6.8.1); signatures on assertions checked (6.8.2); strength, method and recency checked from `acr`, `amr`, `auth_time`, and with no such data the app assumes the minimum (6.8.4) | strong | [6] |
| OWASP: identify the federated identity by `iss` plus `sub`, not `sub` alone; "Notify the user when an identity is added" | strong | [10] |
| Pre-hijacking: an attacker creates an account with the victim's e-mail before the victim, then a provider sign-in that merges by e-mail hands the attacker a way in; 35 of 75 popular services were vulnerable; MFA stops most of it | strong for the study's existence and numbers (paper page); moderate for the attack details (summaries) | [14] |
| nOAuth: an app that keyed users by the `email` claim of a multi-tenant Microsoft Entra app could be taken over, because that claim was mutable and unverified; Microsoft's guidance is never to use `email` for authorization | moderate (vendor documents and security blogs, search summary) | [15] |
| Native apps "MUST use an external user-agent" and "MUST NOT use embedded user-agents"; public native clients use PKCE | strong | [16] §5, §6, §8.12 |
| Google Cross-Account Protection sends signed events (account hijacked, disabled, sessions revoked) to a relying party that registered | moderate (search summary of the Google page) | [17] |

### Rules

| Topic | Rule |
| --- | --- |
| Flow | authorization code with PKCE `S256`, `state` single use and tied to the browser, `nonce` checked, exact redirect URI; never implicit, never ROPC; an app on a phone uses the system browser |
| ID token | signature from the provider's JWKS (discovery document), `iss` equal to the issuer this flow started for (and RFC 9207 `iss` on the callback when the provider sends it), `aud` contains the client id (and `azp` equals it when several audiences), `exp`, `iat` sane, `nonce` |
| Identity key | the pair (`iss`, `sub`), stored in a link table `(user_id, iss, sub, created_at, last_used_at)`, unique on (`iss`, `sub`). Never `email`, `preferred_username` or `name` |
| First sign-in, no link yet, the e-mail belongs to an existing local account | **no automatic link**: "an account with this address exists; sign in to it, then link Google in Settings". This is the pre-hijacking and nOAuth trap |
| Linking | only from a signed-in, uncapped session with a fresh step-up; an alert mail ("Google was linked") |
| New account from a provider | allowed per app; the e-mail is a contact field, taken as verified only when `email_verified` is true and the provider is authoritative for it (Google for its own addresses), else our own confirmation link |
| Second factor | the app's own policy (`second_factor::decide`) still runs after the provider sign-in. Exception per app and per issuer, written down: trust the provider's MFA only when the ID token carries `amr`/`acr` that prove it and `auth_time` is fresh; no data means single factor ([6] 6.8.4). Google sends `amr` only when asked and enabled ([13]), so in practice our second factor applies |
| Step-up | a provider sign-in is not a step-up by itself; a re-authentication with `max_age=0` (`prompt=login`) and a fresh `auth_time` may count when the app accepts it |
| Lost provider account | the link is one way in, not the only one: unlinking is refused when no other way in remains, and an account whose only first factor is a provider is asked to add a passkey or a password; recovery codes and the admin reset work as today. Later: Cross-Account Protection events from Google end sessions and flag the link |
| Providers | first Google (OIDC, stable `sub`, `email_verified`, `hd`); Microsoft only with the issuer per tenant checked and never the `email` claim; GitHub is OAuth, not OIDC (stable numeric id from its API, no ID token): only through an IdP; Apple later. For more than one or two, a self-hosted IdP (HQ item `B-261029-idp-trial`) speaks to them and our apps speak OIDC to it only |

### Verdict

**Secure enough as a first factor** when every rule above holds; **not** as a replacement for the second factor
unless the provider proves MFA in claims the app checks. The protocol part is a well-tested crate's job
(`openidconnect`, MIT, as HQ item `B-261104-auth-s5-oidc-module` plans; decide in a `docs/decisions/` record). The
rules that are ours (link decisions, assurance mapping, unlink refusal) are a pure module with table tests, like
`second_factor`.

## 4. Other improvements, ranked by value per effort

Value: how much risk or friction it removes for consumer apps. Effort: xs < 1 h, s ≤ 1 day, m ≤ 3 days, l more, for
the library part. Weak labels throughout: our estimates.

| # | Improvement | Have | Value | Effort | Library part | Source |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Breached-password check (Pwned Passwords range API, k-anonymity, padding) | no (short built-in list) | high | xs | pure: SHA-1 prefix and suffix, parse the range answer (ignore padded zero-count rows); the app does the HTTP call and fails open with the built-in list | [1] §3.1.1.2, [6] 6.2.12, [18] |
| 2 | New-device sign-in alert with "this was not me" | no (apps send some alerts) | high | s | pure: a `known_device` decision from a long-lived device cookie digest; a `revoke_all` one-time link purpose | [1] §4.6, [6] 6.3.5, [7] |
| 3 | E-mail link module (section 2) | token only | medium-high | s-m | pure: purposes, lifetimes, binding cookie digest, code, state machine; the app stores and mails | section 2 |
| 4 | Federation rules (section 3) | no | high, once an app wants it | s (rules), l (protocol) | pure rules first; `oidc` protocol feature after a decision record | section 3 |
| 5 | Guest preset on the session cap (section 1) | no (cap not built) | medium | xs after the cap | data on `Cap` | section 1 |
| 6 | Device and session list with revoke | apps only | high | none | none in the library (the session is not a library type); the practice already says it | HQ practice |
| 7 | Recovery flow helper (reset needs the second factor or a recovery code; else admin reset; alert) | parts (`recovery`, `second_factor`) | high | s | a pure `recovery::decide` table | [1] §4.2, [6] 6.4.3 |
| 8 | Passkeys as the first factor | **yes** (`webauthn::Passwordless`) | high | done; HQ item `B-261104-auth-s3-passwordless-passkey` looks stale | none | [1], WebAuthn L3 |
| 9 | Recovery codes | **yes** | - | done | none | [1] §4.2 |
| 10 | Step-up freshness | **yes** (`step_up`) | - | done | none | [10] |
| 11 | Risk-based throttling (new device or country asks for the second factor even when the app is `optional`) | no | medium | m | a pure decision over signals the app passes | [7], [10] |
| 12 | Audit log, login notifications | apps only | high | none | none in the library; event names could be shared later | HQ practice |

Items 1 to 4 become backlog items here (at most four, the first one small).

## Recommendation

1. Build the breached-password helper first: tiny, a NIST SHALL, no new dependency (`sha1` is already used by TOTP).
2. Then the e-mail link module with the rules of section 2, `sign_in` behind an app setting that defaults to off.
3. Then the pure federation rules; the `oidc` protocol feature follows a decision record (crate choice), driven by
   the first consumer app that asks for Google sign-in.
4. Then the new-device alert decision.
5. Guest sessions: add the `Guest` preset to the session-cap item before it is built; the first app builds the banner
   and the button.

## Risks

| Risk | Answer |
| --- | --- |
| E-mail link sign-in makes the mailbox enough for a weak account | only as a password replacement with the second factor still required; off by default |
| Mail scanners spend links | `GET` never spends; a button posts |
| A victim clicks a link an attacker requested | the link signs in only the browser holding the binding cookie; the code is typed only on the asking device; the mail says so |
| Account takeover through a provider e-mail | (`iss`, `sub`) only; no automatic link by e-mail; link only from a signed-in session |
| Provider outage or lost provider account | another way in is required; unlink refused when last; recovery codes |
| Guest session on a compromised device | read-only, short, one-tap end, owner alert; sign in there with a phone passkey; a keylogger is not solved |
| The library grows I/O | each module stays pure (the app passes `now`, does HTTP and storage); only the `oidc` feature wraps a crate that takes the app's HTTP client |

## Studied and not taken

- **E-mail codes or links as a second factor.** Forbidden by NIST SP 800-63B-4 §3.1.3.1 and ASVS 5 V6.6.
- **SMS codes.** Restricted by NIST, conditional in ASVS L2 and forbidden at L3 ([6] 6.6.1); the practice already
  says never.
- **Linking provider accounts by matching e-mail ("trust email").** The pre-hijacking study [14] and nOAuth [15].
- **The implicit grant and ROPC.** RFC 9700 §2.1.2, §2.4.
- **Trusting a provider's MFA by default.** Google sends `amr` only on request [13]; ASVS 6.8.4 says assume the
  minimum without data.
- **Detecting the shared device automatically.** Microsoft calls its own detection best effort [2]; the person chooses.
- **A guest session granted by typing a code from another device now.** Device-code phishing [5]; later, only with a
  proximity check.
- **One integration per social provider (GitHub, Apple, ...).** One IdP in front of them is less code to keep secure
  (HQ item `B-261029-idp-trial`).
- **Magic link without browser binding** (the link signs in whichever device opens it). Simpler, but any click on a
  link someone else requested would sign that someone in; we keep the binding and pay with the code step on another
  device.
- **Detecting mail scanners by user agent or IP range** (some vendors do it [8]). Fragile; the button is enough.

## Sources

1. NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management (§2 AAL timeouts,
   §3.1.1.2 blocklist, §3.1.3.1 no e-mail out-of-band, §4.1.2 and §4.6 notifications, §4.2 account recovery, §5.1
   and §5.2 sessions): <https://pages.nist.gov/800-63-4/sp800-63b.html>, read 2026-11-29.
2. Microsoft Entra blog and community answers on "Keep me signed in" and public computers:
   <https://techcommunity.microsoft.com/blog/microsoft-entra-blog/simplified-sign-in-with-multiple-accounts-and-shared-pcs/243236>,
   search summary 2026-11-29.
3. Microsoft, Shared PC concepts: <https://learn.microsoft.com/windows/configuration/shared-devices-concepts>, search
   summary 2026-11-29.
4. FIDO Alliance, Proximity Exchange Protocol (formerly CTAP hybrid), working draft 2026-07-17:
   <https://fidoalliance.org/specs/hybrid/proximity-exchange-protocol-v1.0-wd-20260717.html>; and
   <https://www.corbado.com/blog/webauthn-passkey-qr-code>, search summary 2026-11-29.
5. Microsoft Security, "Storm-2372 conducts device code phishing campaign" (2025-02-13) and the 2026-04 follow-up:
   <https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/>,
   search summary 2026-11-29.
6. OWASP ASVS 5.0, V6 Authentication (6.2.12, 6.3.5 to 6.3.7, 6.4.3, 6.6 intro and 6.6.1 to 6.6.3, 6.8.1 to 6.8.4):
   <https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md>, read 2026-11-29.
7. OWASP Multifactor Authentication Cheat Sheet (e-mail as a factor, recovery, failed-login notification, new device):
   <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>, read 2026-11-29.
8. Mail scanners spending links: <https://github.com/orgs/supabase/discussions/41618>,
   <https://docs.descope.com/flows/use-cases/email-scanner>, <https://stytch.com/products/email-magic-links>, search
   summaries 2026-11-29.
9. Browser-bound links (PKCE for magic links) and the cross-device limit:
   <https://stytch.com/docs/consumer-auth/authentication/magic-links/adding-pkce>,
   <https://supabase.com/docs/guides/auth/sessions/pkce-flow>,
   <https://community.auth0.com/t/passwordless-email-magic-link-must-be-opened-in-same-browser/11404>, search
   summaries 2026-11-29.
10. OWASP Authentication Cheat Sheet (re-authentication with a bound authenticator, `iss` plus `sub`, notify when an
    identity is added, risk signals are not authentication, enumeration):
    <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>, read 2026-11-29.
11. RFC 9700, OAuth 2.0 Security Best Current Practice (§2.1, §2.1.1, §2.1.2, §2.4, §4.4.2):
    <https://datatracker.ietf.org/doc/html/rfc9700>, read 2026-11-29.
12. OpenID Connect Core 1.0 (§2 ID token, `nonce`, `acr`, `amr`, `auth_time`; §3.1.2.1 `max_age`, `acr_values`; §5.1
    `email_verified`; §5.7 claim stability): <https://openid.net/specs/openid-connect-core-1_0.html>, read 2026-11-29.
13. Google Identity, OpenID Connect: <https://developers.google.com/identity/openid-connect/openid-connect>, read
    2026-11-29.
14. Sudhodanan and Paverd, "Pre-hijacked accounts: An Empirical Study of Security Failures in User Account Creation
    on the Web", USENIX Security 2022:
    <https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan>, search summary 2026-11-29.
15. Microsoft, "Migrate away from using email claims for user identification or authorization":
    <https://learn.microsoft.com/en-nz/entra/identity-platform/migrate-off-email-claim-authorization>; Descope's
    nOAuth write-up <https://descope.com/blog/post/noauth>, search summaries 2026-11-29.
16. RFC 8252, OAuth 2.0 for Native Apps (§5, §6, §7.3, §8.12): <https://www.rfc-editor.org/rfc/rfc8252>, read
    2026-11-29.
17. Google, Cross-Account Protection (RISC): <https://developers.google.com/identity/risc/>, search summary 2026-11-29.
18. Have I Been Pwned, Pwned Passwords range API and padding: <https://haveibeenpwned.com/API/v3>,
    <https://www.troyhunt.com/enhancing-pwned-passwords-privacy-with-padding/>, search summary 2026-11-29.
19. Related HQ notes: `docs/design/session-scoped-downgrade.md`, `docs/reviews/2026-11-04-auth-mfa-passkeys-sso.md`,
    `practices/auth-and-security.md` in evocaslab/hq.
