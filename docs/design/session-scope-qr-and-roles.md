# Roles beyond the basics, sessions with less, and sign-in by QR code (design, 2026-12-10)

Status: consultation, not built. Three questions for a multi-tenant web app (browser and PWA only, no native app) that
uses this library:

1. What to add to a role model that already has named actions, roles, groups, a department-subtree scope, delegated
   role management and an organisation admin who holds everything; what not to add; and what a shared authorization
   library should own.
2. A sign-in that creates a session with lowered privileges (chosen by the user, or decided by the device or the
   sign-in method): read-only or a subset of actions, and step-up to raise it; how this fits `session` and `step_up`.
3. Sign-in by QR code with only a web app: the browser's own cross-device passkey flow (WebAuthn hybrid) against an own
   flow where a signed-in phone scans and approves (device-flow style).

Labels: **strong** = a primary document read on the date given, **moderate** = a secondary source, a vendor document,
a search summary or a read of our own or a consumer app's code, **weak** = our own reasoning or not verified. Every
source was read on 2026-12-10 unless it says otherwise; numbers in brackets point to the Sources list.

It builds on two earlier notes: the session cap (a session that holds less than its user, `eff = grants ∩ cap`) and
the guest preset in [login methods](login-methods.md) section 1. This note does not repeat them; it answers what they
left open.

## Answers in short

1. **Add, in this order: explain-why, time-bound assignments, the session cap as the last AND, role templates as
   copies, an access-review export, then API tokens on a trigger. Do not add deny rules, attribute conditions or a
   policy engine.** The library should own the pure evaluator generic over the app's action catalogue (roles, groups,
   scope, admin, delegation checks, expiry, cap, explain) and its law tests; storage, row-level security, routes,
   screens and review workflows stay in the app.
2. **Build it on the session cap; add a policy cap from the sign-in facts and a "raise" that is a new sign-in in
   place, never a step-up.** Effective access = grants ∩ chosen cap ∩ policy cap. A weak method or a new device gets a
   policy cap; raising it needs a proof that the full sign-in would accept (for example a passkey with user
   verification), issues a new session id and is audited. `step_up` stays what it is: freshness inside the session's
   cap, never a widening of it. `session` gains nothing but an optional shorter `Policy` per cap.
3. **Use the browser's cross-device passkey flow (a); do not build the scan-and-approve flow (b) as a sign-in.** The
   hybrid flow checks physical proximity over Bluetooth, which the IETF best practice for cross-device flows calls
   the recommended and strongest option (strong [1]); an own QR flow in a web app has no proximity signal and is the
   textbook QR-login-jacking target [1, 3]. If an own flow is ever needed (a shared device with no passkey support),
   start it from the signed-in phone ("authenticate then initiate" [1]), show a short code to type on the new
   device, and give that device only a capped, short session.

## 1. Roles and permissions beyond the basics

### What exists in the consumer app (moderate: read of its access crate and design decision, 2026-12-10)

| Part | Shape |
| --- | --- |
| Actions | a closed enum in code, `resource.verb` names; an unknown stored name grants nothing |
| Roles, groups | per-tenant data; a role is a set of actions; a user holds roles directly and through groups; rights are the union |
| Deny | none: the union never depends on order |
| Admin | a flag on the user: every action, no role needed |
| Scope | on the **assignment**: organisation, or one department and its subtree; the tree is dated (`[from, until)` parent links), read as of the request's date; only actions marked as having a place can be held in a department |
| Check | a pure `rights(membership)` then `require(action, place)`; the app loads the directory, the membership and the place |
| Delegation | grant only what you hold (roles, assignments, groups, user management); nothing to oneself; a per-tenant lock from check to commit; temporary passwords for others expire in 72 hours |
| Enforcement | every route declared in one table with its access; a test calls each route without the right |

This matches the HQ practice for roles (catalogue in code, roles as data, scope on the assignment, grant only what you
hold) and Kubernetes RBAC ("permissions are purely additive (there are no 'deny' rules)", strong [6]).

### What is worth adding

| # | Feature | Why | Where | Size | Label |
| --- | --- | --- | --- | --- | --- |
| 1 | **Explain-why** | "why may (or may not) X do A at P": the role, direct or through which group, in which scope, or "admin". Cedar returns "the _determining policies_" with every decision [5]; the same data answers "who holds A" and feeds the review export. Cheap because the evaluator is pure. | library: `Rights::explain(action, place) -> Vec<Path>` and `Directory::holders(action)` | s | strong (Cedar), weak (our shape) |
| 2 | **Time-bound assignments** (temporary grants) | "give Ann editor until Friday" without a calendar reminder; an expired assignment grants nothing at the next request. PIM-style just-in-time activation is the same field plus an approval step. | library: `Assignment::until`, `rights(membership, now)`; app: the column and the screen | s (expiry), m (activation with approval) | moderate (PIM, read 2026-11-29 in the session-cap note) |
| 3 | **Session cap as the last AND** | the answer to question 2; it must sit after every grant path (admin included), or the admin flag becomes the gap AWS documents for resource policies | library: `Rights::require` takes the cap, or `Capped<Rights>` | s after the cap module | strong (AWS, earlier note) |
| 4 | **Role templates, copied** | a new tenant starts with "viewer", "editor", "manager" instead of an empty role list. Templates live in code next to the catalogue and are **copied** into the tenant's roles; a later edit of a template never changes a tenant's role. Kubernetes aggregated roles update live by label [6]; that is the opposite and widens existing holders silently. | library: `Template { name, actions }` list type; app: the seed | s | weak (our reasoning), moderate ([6] from memory of the aggregation section; the fetch was cut) |
| 5 | **Access review export** | who holds what, through which path, since when, last used; periodic, by a named reviewer, with "remove" applied. Entra: reviews "at set frequencies such as weekly, monthly, quarterly or annually" with group owners or self-review [7]. | library: the enumeration (from 1); app: the schedule, the reviewer UI, the audit | m | strong |
| 6 | **API tokens** | a token's access = token scope ∩ owner's current rights, evaluated per request, never at mint; already designed in HQ (`permissions-and-tokens`, slices 2 to 4) | library, on a trigger: an app asks for programmatic access | m to l | moderate |
| 7 | **Admin as data, kept** | keep "admin holds everything", but count it in explain-why and the review, put it under the cap, and keep the last-admin and break-glass rules of the practice | library + app | xs | weak |

### What not to add

- **Deny rules.** They make the union order-dependent in the reader's head; the practice allows them only as
  guardrail-only roles, and Kubernetes runs without any [6]. A narrower role or a shorter assignment does the job.
  Revisit only for a tenant-wide guardrail ("nobody outside finance exports invoices") that a role cannot express.
- **Object or attribute conditions (ABAC).** OWASP says "ABAC and ReBAC should typically be preferred" (strong [4]),
  but the model already has the one relation that matters (the dated tree = ReBAC in miniature) and object-level
  checks per request. Add an **owner relation** ("the author may edit their own draft") only when a feature needs it,
  as one more kind of place, not a condition language.
- **A policy engine** (Cedar, OpenFGA, SpiceDB) or policies as tenant data. One evaluator per app, decisions that a
  person can predict, and a catalogue in code beat an engine at this scale.
- **A free permission picker per user** (rights outside roles): it bypasses the review and the templates.

### What the shared library should own

| Owns | Does not own |
| --- | --- |
| a pure evaluator generic over the app's catalogue: a trait for the action type (name, parse, has-place, class for the session cap) | the action list itself (each app's enum) |
| `Directory`, `Membership`, `Assignment` with scope and expiry, `Rights`, `Place`, `Scope` | storage, SQL, row-level security policies, the dated tree's storage and cycle check |
| the delegation checks as pure functions (may grant this role, may change this group, may manage this user), given the caller's and the target's rights | the per-tenant lock and the transaction |
| `Cap` and the intersection with it | the session row, the chooser screen, the banner |
| explain-why and holder enumeration | the review schedule and reviewer UI |
| law tests as a test kit an app runs over its own catalogue: default deny, unknown name grants nothing, union is order-free, more roles never remove, scope inheritance down the tree and never up or sideways, expiry boundary, cap never widens, delegation never grants above the caller | the route table and its walk test (an app pattern the practice describes) |

Relation to the HQ authorization items (`B-261121-authz-*`): those design a token- and zone-based crate for agents,
not yet built. The consumer app's model is built and tested, so the shared crate should **start from it** (roles,
groups, subtree scope, delegation) and take the token chain of the HQ design as a later layer (token ∩ owner ∩ cap).
Whether it becomes a module of this crate (feature `access`) or a second crate in this repository is open; a feature
flag is the smaller step.

## 2. Sessions with less: chosen, imposed, raised

The session cap note already decides the core: a cap on the server-side session row, `eff = G ∩ C` on every check, a
class preset `read-only` and app presets as snapshots, born capped at the last factor, only narrowed, a capped session
mints nothing. Three things it left open are answered here.

### Who decides the cap

| Source | Example | Rule |
| --- | --- | --- |
| The user | "shared device, read-only" on the last-factor screen | chosen cap `C_u`, as in the earlier note |
| The method | password + TOTP or an e-mail link on a new device: `read-only` until a passkey is used; a federated sign-in without proof of a second factor: no `manage` | policy cap `C_p = f(facts)` |
| The device | `device::classify` says the browser is new: no `manage`, no exports, for the first session | part of `C_p` |

`eff = G ∩ C_u ∩ C_p`. The library gets a pure `policy_cap(facts, rules) -> Cap` where `facts` are what the sign-in
already knows (method, second factor used, passkey attachment, device new or known, federated assurance) and `rules`
are the app's table. Default rules: none (full), so nothing changes for an app that does not opt in (weak: our design).

### Raising: a new sign-in in place, not a step-up

The earlier note forbids any "lift" because a lift that costs one factor makes the cap one factor deep. That holds for
a cap the **user** chose on a shared device: there, raising stays sign out and sign in. For a **policy** cap the
standard pattern is different: the server answers "not enough authentication" and names what would be enough; OAuth's
step-up challenge returns `insufficient_user_authentication` with `acr_values` and `max_age`, and the client
re-authenticates to that level and gets a new token, or `unmet_authentication_requirements` (strong [2]).

So "raise" is defined as:

1. Only `C_p` can be raised; `C_u` never is.
2. The proof must meet the rule that would have given no cap at sign-in (for example a passkey with user verification
   when the cap came from "password on a new device"). A TOTP code does not raise a cap that a TOTP sign-in caused.
3. A raise issues a **new session id** (OWASP: renew the id after any privilege change, already cited in the earlier
   note), copies `C_u`, recomputes `C_p` from the new facts, writes an audit row and sends no mail (the user did it).
4. A refused request carries the reason (`session_capped` plus what would raise it), so the UI offers "use your
   passkey to unlock editing" instead of "forbidden".

### Fit with `session.rs` and `step_up.rs` (moderate: read of both modules, 2026-12-10)

- `session::Policy` and `Times` are unchanged. A capped session may have a **shorter** policy; the app picks the
  `Policy` per cap (for example idle 15 min, absolute 2 h for the guest preset). No new type is needed; a doc example
  shows it.
- `step_up::StepUp` stays freshness only: its `Grant` says "this person proved themselves at time t", it never
  changes the cap. A step-up inside a capped session is allowed only for actions the cap admits (an app preset that
  keeps some writes); `read-only` admits no step-up action, as before. No change to its types.
- New, small: `session_cap::raise(current: &Cap, user_cap: &Cap, new_facts, rules) -> Cap` that recomputes the policy
  part and never returns more than `user_cap` (a law test), and an `Outcome` for the app that says "rotate the id".

## 3. Sign-in by QR code in a web app

### (a) The browser's cross-device passkey flow (WebAuthn hybrid)

What it is: on the computer the browser shows a QR code; the phone scans it, the two devices find each other over
Bluetooth Low Energy and talk through a relay over the internet; the phone signs with its passkey for the site. "The
CDA flow proves proximity by leveraging BLE advertisements" and "provides the best protection against attacks on the
unauthenticated channel" (strong [1], RFC 10027 section 6.2.3).

What it needs:

| Side | Need | Label |
| --- | --- | --- |
| The site | discoverable passkeys with user verification required (this library: `webauthn::Passwordless`); do not limit `authenticatorAttachment` to `platform`; nothing else, CTAP "is implemented by authenticators and client platforms, not Relying Parties" | strong [9] for the last part, moderate for the rest |
| The phone | a passkey for this site in its passkey provider (synced or created there); screen lock on; Android 9+ or iOS 16+; Bluetooth on | moderate [8] |
| The computer | Bluetooth on; Windows 10+, macOS Ventura+, ChromeOS 109+; Chrome or Edge 109+, Safari 16+, Firefox 122+ | moderate [8] |
| Linux computers | Chrome works in one vendor test (Ubuntu 24.04, Chrome 142); Firefox on Linux shows no phone option, the Mozilla bug is open | moderate [10] |

The weak spot is the phone that has **no passkey for the site**: the user scans and gets an error. A WebAuthn
extension that lets the site give a fallback URL the phone opens in that case is only an intent to prototype (May
2026) [11]. Until then the app should offer "create a passkey on your phone" first (sign in on the phone, add a
passkey), and keep the password + second factor path.

WebAuthn Level 3 is a W3C Recommendation (25 August 2026) and has user-agent `hints` and a `hybrid` transport [12]; a
"Sign in with your phone" button can pass the hint so the browser goes straight to the QR code (moderate: the section
exists, its exact value list was not read today).

### (b) An own scan-and-approve flow (device-flow style)

The flow: the new device shows a QR code that carries a pending sign-in id; a phone already signed in scans it, the
user approves, the new device (polling) gets a session. RFC 8628 allows a QR code for the verification URI [13].

Why it is weak in a web app:

- **Relay phishing.** The attacker opens the real sign-in page, copies its QR code into a phishing page or message
  ("scan to verify your account") and refreshes it as it expires; the victim approves, the attacker's browser is
  signed in. This is QRLjacking (moderate [3]) and RFC 10027's cross-device session phishing, effective "even when
  multi-factor authentication is deployed" (strong [1]). RFC 8628 itself warns the flow may be "initiated on a device
  in an attacker's possession" [13].
- **Number matching does not stop it.** It stops push fatigue, not a relay: the attacker's page shows the attacker's
  number. RFC 10027's closest control, a code the user carries between devices, has the limit that attackers "tell the
  user to expect" it (strong [1]); user education alone is "not enough" (strong [1]).
- **No proximity.** A web app has no Bluetooth or NFC; IP and rough location are weak signals (VPN, mobile carriers).
  RFC 10027: implementers "SHOULD avoid cross-device flows if risks cannot be sufficiently mitigated" [1].

If an own flow is ever needed (for example a shared device whose browser cannot do hybrid), build the safer variant:

| Control | Choice | Source |
| --- | --- | --- |
| Direction | **authenticate then initiate**: the signed-in phone starts it ("sign in another device"), after a passkey step-up; the attacker cannot start one | strong [1] 6.1.15 |
| Carrier | the phone shows a short code (and a QR for a device with a camera); the user types it on the new device | weak (our design) |
| Code | single use, 2 to 5 minutes, rate-limited per account and per client, high-entropy pending id plus a short user code | strong [13] 5.1, 5.2; [1] 6.1.2, 6.1.3 |
| Binding | the new device's browser gets a secret when it enters the code; the session goes only to that browser (the poller that holds the secret), never to a second claimant | weak (our design, after RFC 8628's device code) |
| Context | the phone shows what the new device said about itself (browser, OS, rough place, time) and a decline that is at least as prominent as accept | strong [1] 6.1.14; moderate [3] |
| Result | always a **capped** session: `read-only` and the guest lifetimes by default, never `manage`; an alert to the account; listed in the session list with "sign out" | the session-cap note, option D |

## Build steps

| # | Step | Where | Size |
| --- | --- | --- | --- |
| 1 | `session_cap` module (`Cap`, `narrow`, `allows`, text form, laws); already an HQ item | library | s |
| 2 | Access evaluator extracted from the consumer app, generic over the action catalogue, with its law test kit | library (feature `access`) | m |
| 3 | Explain-why and holder enumeration on the evaluator | library | s |
| 4 | Time-bound assignments (`until`, `now` in `rights`) | library s, app s | s |
| 5 | Cap as the last AND in `require` (admin included) | library | s |
| 6 | `policy_cap(facts, rules)` and `raise` with the rotate outcome | library | s |
| 7 | Consumer app: cap column, chooser, policy rules, raise screen, banner, `session_capped` | app | m |
| 8 | "Sign in with your phone" (hybrid) button, passkey-on-phone guidance, a doc page | app, doc in library | s |
| 9 | Role templates as copies; access review export | library s, app m | m |
| 10 | API tokens on the evaluator (token ∩ owner ∩ cap) | library and app, on a trigger | l |
| 11 | Own "sign in another device" flow (3b, safer variant) | only on a real need | l |

## Guessed, not verified

- Whether the shared evaluator should be a feature of this crate or a second crate: our reasoning only.
- The `hints` value list and browser support for the `hybrid` hint: the section exists in the Recommendation, the
  value list was not read.
- Linux browser support for hybrid: one vendor test and an open Firefox bug, no official statement.
- That number matching does not stop a relay: our reasoning from the attack's shape, consistent with RFC 10027's limit
  on request-initiation codes; no source states it in those words.
- Kubernetes aggregated roles: from memory of the page; the fetch was cut before that section.
- The raise rules (only the policy part, a new id, no mail) and the safer own-QR variant's binding: our design.

## Sources

Read 2026-12-10 unless noted.

1. RFC 10027 (BCP 247), Best Current Practice for Security of Cross-Device Flows, August 2026 (sections 4, 6.1, 6.2.3): <https://datatracker.ietf.org/doc/draft-ietf-oauth-cross-device-security/>
2. RFC 9470, OAuth 2.0 Step Up Authentication Challenge Protocol: <https://www.rfc-editor.org/rfc/rfc9470.html>
3. OWASP community, QRLjacking: <https://community.owasp.org/attacks/Qrljacking>
4. OWASP Authorization Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html>
5. Cedar, authorization (forbid overrides permit, default deny, diagnostics): <https://docs.cedarpolicy.com/auth/authorization.html>
6. Kubernetes, RBAC authorization (read up to the escalation section; the rest from the earlier HQ practice read): <https://kubernetes.io/docs/reference/access-authn-authz/rbac/>
7. Microsoft Entra, what are access reviews (page updated 2026-12-08): <https://learn.microsoft.com/en-us/entra/id-governance/access-reviews-overview>
8. Google Account Help, sign in with a passkey (search summary: Bluetooth on both devices, OS and browser minimums): <https://support.google.com/accounts/answer/13548313>
9. passkeys.dev, terms (cross-device authentication, CTAP hybrid): <https://passkeys.dev/docs/reference/terms/>
10. Search summary: a vendor test of passkeys on Linux browsers <https://www.bitdefender.com/business/support/en/77211-1457219-passkey-support-on-linux-browsers.html> and Mozilla bug 1895756 <https://bugzilla.mozilla.org/show_bug.cgi?id=1895756>
11. Chromium blink-dev, Intent to Prototype: WebAuthn Cross-Device Fallback URL Extension (2026-05-05): <https://groups.google.com/a/chromium.org/g/blink-dev/c/sGm7WIm161w>
12. W3C, Web Authentication Level 3, Recommendation 2026-08-25: <https://www.w3.org/TR/webauthn-3/>
13. RFC 8628, OAuth 2.0 Device Authorization Grant (sections 3.3.1, 5.1, 5.2, 5.4): <https://www.rfc-editor.org/rfc/rfc8628.html>
14. Earlier notes: [login methods](login-methods.md) (2026-11-29) and the HQ session-cap design (`docs/design/session-scoped-downgrade.md`, 2026-11-29), with its sources for AWS session policies, Entra PIM, OWASP session management and NIST SP 800-63B-4.
