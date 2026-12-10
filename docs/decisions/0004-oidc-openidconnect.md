---
id: 0004-oidc-openidconnect
status: accepted
date: 2026-12-10
reopen_when: openidconnect drops `rsa` 0.9 and `chrono`, a maintained alternative with the same checks appears, or a consumer needs a signing algorithm other than RS256 and ES256
---

# 0004: OpenID Connect relying party: `openidconnect` 4 behind the `oidc` feature

## Context

Apps sign people in through one OpenID Connect issuer. The checks (PKCE, `state`, `nonce`, `iss`, `aud`, `exp`,
JWKS signature) are the part that goes wrong when written by hand. Guidance:
[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) section 3.1.3.7,
[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) (mix-up), OAuth 2.0 Security BCP (RFC 9700).

## Considered options

| Option | Licence | Notes |
| --- | --- | --- |
| `openidconnect` 4 | MIT | the checks, JWKS and PKCE are done and tested upstream; brings `oauth2`, `rsa` 0.9, `chrono` |
| `jsonwebtoken` plus our own flow | MIT | smaller tree, but the claim checks and key matching are ours to get wrong |
| Leave it to each app | n/a | every app repeats the checks |

## Decision

Use `openidconnect` 4 without an HTTP client feature, behind the off-by-default feature `oidc`. The wrapper restricts
the signature algorithms to `RS256` and `ES256`, pins the verifier clock to the app's `now`, takes `state`, `nonce`
and the PKCE verifier from a single-use `Pending` value, and adds what the library leaves to the caller: the pending
issuer (mix-up), the RFC 9207 `iss` parameter, the step-up freshness and the step-up identity.

## Consequences

- `cargo deny` needs two advisory ignores, both only with the feature on: RUSTSEC-2023-0071 (`rsa` 0.9, a timing
  attack on private-key operations; here the crate only verifies with public keys, and 0.9 has no fix) and
  RUSTSEC-2026-0543 (`chrono` unmaintained, no vulnerability). Reopen when upstream moves.
- The app supplies the HTTP client (no redirects) for discovery and the token request.
- `p521` and `ecdsa` were moved to their fixed versions in `Cargo.lock` on the way.
