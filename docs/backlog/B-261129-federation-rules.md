---
id: B-261129-federation-rules
status: todo
requested: 2026-11-29
request: R-2611291501-efba
area: product
priority: 4
---

# `federation`: pure rules for provider sign-in (link, create, assurance, unlink)

Rank 3 of [docs/design/login-methods.md](../design/login-methods.md#3-sign-in-through-google-and-other-oidc-providers).
The maintainer wants Google and other providers in the shared library. The protocol (authorize URL, PKCE, token
exchange, JWKS) is the `oidc` feature planned in HQ item `B-261104-auth-s5-oidc-module` and needs a decision record
first; the rules that are ours come first, as a pure module like `second_factor`.

Scope:

- `Identity { iss, sub }` as the only key; `email` is never part of it.
- `decide_sign_in(identity, existing_link, account_with_same_email, policy) -> Decision`: `SignIn(user)`,
  `CreateAccount` (when the app allows it), `RefuseEmailTaken` (an account with that address exists and no link:
  "sign in, then link"), never a link by e-mail.
- `may_link(session)`: only an uncapped, freshly stepped-up session; `may_unlink(ways_in)`: refused when no other way
  in would remain.
- `assurance(claims, trusted_issuers, now) -> Assurance`: `SingleFactor` unless the issuer is trusted by the app and
  `amr`/`acr` prove MFA with a fresh `auth_time`; missing data is `SingleFactor` (ASVS 5 6.8.4). `second_factor` then
  decides as after a password.

## Done when

- Table tests: unknown identity + same e-mail account gives `RefuseEmailTaken`; a link from a capped or stale session
  is refused; unlink of the last way in is refused; `amr: ["pwd"]` gives `SingleFactor`; `amr: ["mfa"]` from an
  untrusted issuer gives `SingleFactor`; from a trusted issuer with a stale `auth_time` gives `SingleFactor`.
- `tests/practices.rs` asserts that no function takes an e-mail as the identity key.
- `docs/use-cases.md` no longer lists all of federation as out of scope (the protocol part still is until the `oidc`
  feature lands); README, codemap and Vocabulary name it; a changelog fragment.
