# Company SSO through a broker, risk-based step-up and the new-device alert (design, 2026-12-27)

Status: design, not built. Item `B-261104-auth-s7-company-sso-idp`. It continues
[login-methods.md](login-methods.md) (sections 3 and 4, ranks 2 and 11). Fixed before this note: apps speak OpenID
Connect (OIDC) only; a self-hosted identity provider (IdP), the "broker", speaks SAML to the customer's IdP.

Labels: **strong** = primary text or product source code read; **moderate** = vendor page, advisory title or our own
code; **weak** = our reasoning, or not verified. Numbers in brackets are Sources. Product code was read on its main
branch, not run.

## Answers in short

1. **Broker: Keycloak, one realm per customer, beside Kanidm, only in a deployment that needs SAML.** Each customer
   then has its own `iss`, so the library's (`iss`, `sub`) key already keeps customers apart.
2. **A broker's `auth_time` is not the time the person typed something.** With a SAML upstream it is the time the
   broker got the assertion. `begin_step_up` sends only `max_age=0`, which Keycloak does not turn into `ForceAuthn`;
   `prompt=login` does. Fix that first. A brokered re-sign-in still stays a weak step-up: prefer a factor in the app.
3. **Risk: signals only raise the demand; only a fresh `step_up::Grant` satisfies it.** No signal, not even a known
   device, gives a discount. A small pure module `risk` with one function.
4. **The new-device alert is good.** Missing: cookie rotation, one cookie per account, an alert for "right password,
   failed second factor", collapsing of floods, and forgetting devices after "this was not me".

## Part 1. The broker

### What the products do

| | Keycloak 26.8 | Zitadel 4.23 | Authentik 2026.11 | Ory Polis 26.2 |
| --- | --- | --- | --- | --- |
| Licence [1] | Apache-2.0 | AGPL-3.0 | MIT, plus enterprise folder | Apache-2.0 |
| RAM stated [2] | 1250 MB per pod | 512 MB, plus PostgreSQL | host of 2 GB | not checked |
| `ForceAuthn` sent [3] | setting, or `prompt=login` | never | setting only | per request or setting |
| `max_age` to SAML | no | no | no | not found |
| `acr` in ID token | broker's own level | empty ("PLANNED") | fixed text | not found |
| `amr` for SAML user | broker's own factors | only broker's own factors | only broker's own factors | not found |
| `auth_time` | broker's login time | broker's session time | broker's login time | not found |

Reading of the table (strong unless marked; [3]):

- **Keycloak** sets `ForceAuthn` when the SAML setting is on or the app sent `prompt=login`. Its `max_age` check needs
  an existing broker session and gets none at this point, so `max_age=0` alone sends no `ForceAuthn`. An OIDC upstream
  has its `auth_time` copied; a SAML upstream has not (`AuthnInstant` is not used).
- **Zitadel** ignores all request parameters when it starts a SAML sign-in, so the upstream may answer from an old
  session while the broker reports a fresh time. It counts an IdP sign-in as one factor and gives it no `amr` value.
- **Authentik** has a static "force" switch per source.
- **No product was seen to pass on the upstream's `AuthnContextClassRef`.** For Keycloak, users report the same, with
  hand-made mappers as the workaround (moderate, [4]).
- **Nobody was seen to check that the upstream obeyed `ForceAuthn`.** The Go SAML library that Zitadel uses has an
  advisory of 2026-12-23 for exactly that in its middleware part (moderate, title only; [5]).

### Advisories (from each project's GitHub list, 2026-12-27; [5])

- **Keycloak**, 2026: an unsigned encrypted assertion accepted beside a signed one (CVE-2026-2092); a metadata import
  that turns signature validation off (CVE-2026-16443); IdP-initiated login bypassing "link only" (CVE-2026-16442).
  Fixed at the latest in 26.4.14, 26.6.5 and 26.7.1.
- **Authentik**, 2026: signature bypass (CVE-2026-25922), signature wrapping (CVE-2026-47201), assertion confusion and
  replay (CVE-2026-94612), and NameID cut at an XML comment twice (CVE-2026-40165, CVE-2026-57580).
- **Zitadel**, 2026: SAML IdP confusion, where one customer's IdP signs in another customer's user
  (GHSA-x4c7-fpcx-w9q6, fixed in 4.19.2, no 3.x fix); an unauthenticated takeover through account linking
  (GHSA-g8gj-gq47-xgf4); e-mail auto-linking without checking verification (CVE-2026-56666); and more in its sign-in
  UI up to 2026-12-22.
- **Polis**: one listed, not SAML. A short list may mean less review, not more safety (weak).

All SAML brokers fail in the same place. So the broker needs a patch deadline (we suggest 7 days for high; weak).

### Decision A: which broker

1. **Keycloak (recommended).** The only one read that forwards a re-authentication request per sign-in, and a realm
   per customer gives an `iss` per customer. Cost: the largest memory use and many settings to get wrong.
2. **Zitadel.** Lighter, organisations built in. No `ForceAuthn`, an empty `acr`, AGPL, one `iss` for all
   organisations of an instance (weak: not checked), and this year's takeovers sit on exactly the path we need.
3. **Authentik.** Pleasant to run; four kinds of SAML assertion flaw in one year.
4. **Ory Polis.** A thin SAML-to-OIDC bridge. Worth a trial if Keycloak is too heavy. It asks for an e-mail NameID by
   default, which is a linking trap, and its assurance claims were not found.

Risk of 1: realm count. We did not verify how many realms one server holds well (weak); test before 50 customers.

### Decision B: where it stands

1. **Beside Kanidm, per deployment (recommended).** Own people use Kanidm; a deployment with a SAML customer adds
   Keycloak. The app holds one `oidc::Provider` per issuer. A deployment without SAML customers pays nothing.
2. **Behind Kanidm.** Kanidm's source has an OAuth2 client for an upstream (strong), but no SAML and no user
   documentation that we found (moderate). A second hop also hides strength and time once more. No.
3. **Replace Kanidm.** One product to run, but every own user moves to the heavier one with more advisories. Reopen
   when most deployments have SAML customers.

HQ's identity note names Zitadel as the fallback if the Kanidm trial fails. That is another question (own users); this
note only says that Zitadel should not be the SAML broker.

### Decision C: the second factor after a company sign-in

1. **The app's own policy still runs (recommended; today's behaviour).** With no upstream claims the sign-in is
   `Assurance::SingleFactor`, as ASVS 6.8.4 asks (strong, [6]).
2. **The broker asks for it.** A Keycloak "post login flow" can demand a second factor after the upstream (moderate,
   [2]). The app then trusts that realm's `acr` in `TrustedIssuer::mfa_acr`. Use it when several apps share a realm.
3. **Waive by contract** ("our IdP enforces MFA"). A written setting per issuer, never derived from a claim. Not built
   until a customer asks.

### Rules for the broker

- One realm per customer; no realm holds two upstreams that do not trust each other.
- Require signed assertions, sign our requests, and check the signature setting again after every metadata import.
- SP-initiated only: switch IdP-initiated login off, or do not publish it.
- NameID: `persistent`, or an immutable attribute as the principal. Never e-mail, UPN or a transient id: a reused
  address would open the old person's account (weak: our reasoning; OIDC Core 5.7 says the same of `email`, [7]).
- "Trust Email" off. The first-login flow must not link to an existing user by e-mail.
- Changing the NameID format or the realm changes `sub`: it is a relink of every user, not a setting.

### What the app must check

- The issuer comes from the tenant the person is entering. An e-mail domain may choose a button, never an account.
- After `finish`: the linked user belongs to the tenant that owns this `iss`. A user of tenant A is refused at B's.
- `decide_sign_in` as today: never by e-mail. For just-in-time accounts use `NewAccounts::Allowed` only on issuers the
  tenant's administrator set up.
- If the tenant demands SSO, its password, e-mail-link and reset routes are closed too, except a named break-glass
  account. Otherwise a person who left the company still gets in.
- SAML says nothing when someone leaves. Keep the session lifetime short (24 h or less) or add de-provisioning.

### What the library lacks

| Gap | Fix | Slice |
| --- | --- | --- |
| `begin_step_up` sends no `prompt=login` | send both parameters | 1 |
| Docs treat `auth_time` as the person's sign-in | say what it means behind a broker | 1 |
| Nothing ties an issuer to a tenant | `federation::Connection`, a pure check | 5 |
| No `acr_values` request | none now: no broker forwards it to SAML | later |
| No upstream or organisation claim in `Verified` | not needed with one realm per customer | later |

**The limit of a brokered step-up** (weak: our reasoning from the code read). `prompt=login` travels through the
browser, so whoever controls the browser can remove it. Normally `auth_time` shows that; behind a SAML broker the
time is always fresh, so `finish` cannot see it. It does stop a thief who has only the app's session cookie, because
they must still sign in upstream. So: ordinary writes may accept it; managing roles, factors or keys needs a factor in
the app.

## Part 2. Risk-based step-up

### What the standards say

- NIST: fraud indicators "MAY be used", for example an unexpected location or address block, but their use "does not
  impact or change the AAL of a transaction or substitute for an authentication factor" (strong, [8] section 2).
- NIST 5.3: a session may be monitored by usage, device and browser traits, location and IP; the reaction is to
  reauthenticate, end the session or notify; the data goes into the privacy assessment (strong, [8]).
- OWASP MFA: "developers must ensure that risk signals cannot be spoofed"; location is "easy for an attacker to
  bypass" (strong, [9]). OWASP Authentication: fingerprints, addresses and remembered-device cookies are "risk
  signals, not … substitutes for authentication" (strong, [10]).
- ASVS 8.1.4 and 8.2.4 (L3): document the attributes, thresholds and actions; apply them to new and running sessions
  (strong, [6]).

### Which signals

| Signal | Who controls it | Use |
| --- | --- | --- |
| Last strong proof (`Grant`: method, time) | our server | the only thing that satisfies a demand |
| Session age, sign-in facts | our server | raises when old, weak or unknown |
| Failed second steps on this account | our server; needs the password first | raises |
| Device cookie, compared with the session's device | our random value; can be stolen | raises when other or missing |
| Failed password steps from strangers | anyone | not used: it would let strangers nag the owner |
| IP, network, country, travel speed | the client, by proxy or VPN | hint, raises only |
| User-Agent, fingerprint, language | the client, by typing it | hint, raises only |

### Decision D: the shape

1. **Demand as a maximum of rules (recommended).** Each rule gives a demand; the result is the highest. Raising only is
   true by construction, reasons can be logged, and a table test covers it.
2. **A score with thresholds.** Usual in products; weights are guesses, a "good" signal can cancel a bad one, and
   nobody can say why a person was asked.
3. **More rules in `session_cap::Rules`.** It decides once, at sign-in, and limits instead of asking. Keep it for that.

### API sketch

```rust
/// Ordered: a later one is stricter.
pub enum Demand { None, StepUp, StrongStepUp, SignInAgain }
/// The session's device cookie on this request, against the one stored at sign-in.
pub enum SessionDevice { Same, Other, Missing, Unknown }
/// Spoofable. Can only raise. `at`: when the app first saw it in this session.
pub struct Hint { pub kind: HintKind, pub at: OffsetDateTime }
pub enum HintKind { NewNetwork, NewCountry, ListedAddress, ImpossibleTravel, NewUserAgent }
/// Kept by the server.
pub struct Observed<'a> {
    pub class: session_cap::Class,
    pub times: Option<session::Times>,
    pub grant: Option<&'a step_up::Grant>,
    pub device: SessionDevice,
    pub failed_second_steps: Option<usize>,
}
pub struct Assessment { pub demand: Demand, pub reasons: Vec<Reason> }
pub fn assess(seen: &Observed<'_>, hints: &[Hint], limits: &Limits, now: OffsetDateTime) -> Assessment;
/// The methods to offer; empty means refuse, never "let through".
pub fn methods(demand: Demand, available: &[step_up::Method]) -> Vec<step_up::Method>;
```

No HTTP, storage or clock. The module sits in the `flow` context, because it uses `sessions` and `factors`.

- `methods`: `StepUp` offers all available. `StrongStepUp` offers only a passkey if the account has one, else TOTP,
  never the password alone. The result goes to `StepUp::with_methods`.
- A grant answers a hint only if it is **newer than the hint**. So a grant from before the network changed does not
  count, and a person who has just proved themselves is not asked again for the same hint.
- A step-up does not widen a capped session; that stays `session_cap::raise`. `throttle` counts the failures;
  `risk` only reads the number. `federation`: a brokered sign-in is a sign-in fact, never a `Grant`.

### Rule table (the strictest row that applies wins)

| Condition | `Read` | `SensitiveRead`, `Write` | `Manage` |
| --- | --- | --- | --- |
| Baseline, nothing raised | None | None | StepUp |
| Session older than `Limits::write_age` (12 h) | None | StepUp | StepUp |
| Any hint newer than the grant | None | StepUp | StrongStepUp |
| Device `Missing` or `Unknown` | None | StepUp | StrongStepUp |
| Failed second steps at the limit (3), or unknown | None | StepUp | StrongStepUp |
| Device `Other` | StepUp | StrongStepUp | SignInAgain |
| `times` absent or in the future | SignInAgain | SignInAgain | SignInAgain |

A fresh grant of enough strength turns `StepUp` or `StrongStepUp` into `None`; nothing removes `SignInAgain`. Exports
and secret reveals are app actions that may ask for the `Manage` column. The numbers are our choice (weak).

**Fail-closed**: unknown is the worst value of its row; a grant dated in the future is no grant; an unclassified
action is `Manage`; an empty method list refuses. A lookup that failed (an IP list is down) gives *no hint*, not a
good one: the baseline still stands, so an outage neither opens nor blocks the app.

**Property tests** (`tests/properties.rs`): adding a hint never lowers the demand; making one observed value worse never
lowers it; `Read` ≤ `Write` ≤ `Manage` for equal input; order and repetition of hints do not matter; without a
fresh grant `Manage` is never `None`; any times, `OffsetDateTime` limits included, never panic.

**Privacy**: the library sees kinds of hints, never an address or a place. The app keeps raw values for a short time.

## Part 3. The new-device alert

Keep as it is: a random 256-bit cookie, digest only, constant-time comparison, no User-Agent or IP in the decision,
failed guesses never mail, a one-purpose `RevokeAll` link.

Gaps, each with the proposal:

- **The cookie never changes**, so a stolen copy stays `Known` for up to 400 days and silences the alert.
  `device::rotate(known, received, now)` returns the matching row's index and a new `Issued` that keeps `first_seen`;
  the app replaces the row at each sign-in. If a thief used the copy first, the owner's next sign-in is `New` and
  alerts; if the owner was first, the thief's is. The OWASP device-cookie protocol also issues a cookie after each
  successful login (strong, [11]). A lost response costs one extra mail. Malware on the device is not stopped; Device
  Bound Session Credentials aim at that, but are an early draft (strong, [12]).
- **One cookie per browser**: two people sharing it overwrite each other, a mail at every change. Name it per account:
  `__Host-device-<first 16 hex of SHA-256(user id)>`. Adding the existing cookie to the second user is unsafe: a
  planted cookie would become a known device.
- **Right password, failed second factor is silent**, though it is a good sign of a leaked password and ASVS 6.3.5
  names it (strong, [6]). Add an `Attempt` value for it.
- **A browser that drops cookies mails each time**, and people learn to ignore the mail. Send the first alert at once,
  collapse more within an hour into one summary, never drop. Cap device rows per user (20), oldest out first.
- **"This was not me" ends sessions only.** The thief's device stays known, also for `sign_in::Typed::known_device`.
  Delete all device rows too.
- **`FactorChanged` has no sibling mails** for password, address and provider-link changes (ASVS 6.3.7). Add
  `MailKind`s, never collapsed. An address change also mails the *old* address: NIST sends notices to all stored
  addresses (strong, [8] 4.6).
- **Provider sign-ins are not named in the docs**, so an app may skip the alert there. Say it, with a test. For a
  provider-only account "choose a new password" means nothing: end the app's sessions and say "tell your company's
  administrator"; the broker session is not ours to end.

## Build slices

1. **`prompt=login` in `begin_step_up`** (xs). Done when the URL has `max_age=0` and `prompt=login`, an opt-out exists
   for issuers that refuse it, the docs state the broker limit, and CHANGELOG has a Migration line.
   Tests: step-up URL has both; `begin` has neither; the opt-out drops only `prompt`; stale `auth_time` still refused.
2. **Device rotation and forgetting** (s). Done when `rotate` exists and the docs give the per-account name, the row
   cap and "delete the device rows" on `AllSessionsRevoked`.
   Tests: old cookie is `New` after rotation; `first_seen` kept; a forgotten or foreign cookie is not rotated; garbage
   never panics.
3. **Alert cases** (s). Done when a password-only attempt alerts from any non-known device and the mails exist for
   password, address and provider changes. `Attempt` is not `non_exhaustive`: a breaking change, one minor version.
   Tests: full `Attempt` × `Seen` table; a wrong password never alerts; every new mail carries `RevokeAll`.
4. **`risk` module** (m). Done when `assess` and `methods` follow the table and `ARCHITECTURE.md` has its codemap,
   context and vocabulary rows.
   Tests: the whole table; the six properties; a grant older than a hint; an empty method list.
5. **`federation::Connection`** (s; when the first SAML customer is real). Issuer, tenant, new-account rule, SSO
   required. Done when a pure check refuses a user of another tenant.
   Tests: two tenants, two issuers, crossed; unknown issuer; SSO required closes password and e-mail link.
6. **Broker trial** (m; HQ `infra/`, same trigger). Done when Keycloak with a test SAML IdP shows: `ForceAuthn` in the
   request after slice 1; the real `auth_time`, `acr`, `amr`; an unsigned and a wrapped assertion refused; a restore.

## Risks

- **The broker is a new way into every customer account.** Patch deadline, admin console off the public network, app
  second factor on.
- **Too many prompts.** A mobile network changes often: start with `NewCountry` and `ListedAddress`; log the reasons
  for two weeks before `NewNetwork` asks anybody.
- **Main branch is not a release.** The claims from product code need the trial of slice 6.

## Studied and not taken

- **SAML in the apps or in this library.** Fixed by the item, and the advisories above show the price.
- **Dex.** Its own page calls the SAML connector unmaintained and "likely vulnerable to authentication bypass"
  (strong, [13]).
- **Fewer prompts on a known device or office network.** That lets a stealable or spoofable signal lower the demand.
- **Fingerprinting scripts, typing rhythm.** Spoofable, privacy cost, a new dependency.
- **Binding a session hard to its IP.** Breaks mobile users; OWASP calls it detection, not a trusted defence ([14]).

## Open

| Question | Default |
| --- | --- |
| Is `prompt=login` on for every issuer? | yes, with an opt-out; check Google first (we think it lacks `login`; weak) |
| May a brokered step-up allow `Manage`? | no; a factor in the app |
| Who runs the broker for a customer's own deployment? | the deployment's operator; we give the settings list |
| De-provisioning (SCIM, or short sessions)? | sessions of 24 h or less; SCIM when a customer asks |
| Does the password-only alert go out at once? | yes, once per hour and user |

## Sources

All read 2026-12-27.

1. Licence files and latest releases: <https://github.com/keycloak/keycloak>, <https://github.com/zitadel/zitadel>,
   <https://github.com/goauthentik/authentik>, <https://github.com/ory/polis>.
2. Sizing and flows: <https://www.keycloak.org/high-availability/multi-cluster/concepts-memory-and-cpu-sizing>,
   <https://zitadel.com/docs/self-hosting/manage/production>,
   <https://docs.goauthentik.io/install-config/install/docker-compose/>,
   <https://www.keycloak.org/docs/latest/server_admin/index.html> (read in part).
3. Source files, main branch. Keycloak: `SAMLIdentityProvider`, `SAMLEndpoint`, `OIDCIdentityProvider`,
   `OIDCLoginProtocol`, `AuthenticationManager`, `AcrProtocolMapper`. Zitadel: `internal/idp/providers/saml`,
   `internal/api/oidc/amr.go`, `auth_request_converter_v2.go`. Authentik: `sources/saml/processors/request.py`,
   `providers/oauth2/id_token.py`. Polis: `npm/src/controller/oauth.ts` only. Kanidm: `idm/oauth2_client.rs`.
4. Keycloak forum on upstream `amr` (search summary):
   <https://forum.keycloak.org/t/best-way-to-propagate-amr-claims-served-by-external-identity-provider/29459>.
5. The "Security advisories" lists of the repositories in 1 and of <https://github.com/crewjam/saml> (titles and fixed
   versions, not each text); Zitadel IdP confusion: <https://codeant.ai/security-research/ghsa-x4c7-fpcx-w9q6>.
6. OWASP ASVS 5.0, V6 (6.3.5, 6.3.7, 6.8.1 to 6.8.4) and V8 (8.1.3, 8.1.4, 8.2.4): <https://github.com/OWASP/ASVS>.
7. OpenID Connect Core 1.0, sections 2, 3.1.2.1, 3.1.3.7: <https://openid.net/specs/openid-connect-core-1_0.html>
   (5.7 as cited in login-methods.md).
8. NIST SP 800-63B-4, sections 2, 4.6, 5.3: <https://pages.nist.gov/800-63-4/sp800-63b.html>.
9. OWASP Multifactor Authentication Cheat Sheet:
   <https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html>.
10. OWASP Authentication Cheat Sheet:
    <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>.
11. OWASP, device cookies: <https://community.owasp.org/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies>.
12. W3C, Device Bound Session Credentials, editor's draft 2026-12-14: <https://w3c.github.io/webappsec-dbsc/>.
13. Dex, SAML connector: <https://dexidp.io/docs/connectors/saml/>.
14. OWASP Session Management Cheat Sheet:
    <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>.
