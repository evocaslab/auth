# Brand book: auth

auth is a shared Rust library of EvoCASLab. It has no logo of its own: it carries the lab's umbrella brand
([evocaslab/site `docs/brand.md`](https://github.com/evocaslab/site/blob/main/docs/brand.md)) and is written as the
plain word **auth**. Colours and the name live in [`brand/brand.yaml`](../brand/brand.yaml); no other file defines them.

## Name

**auth**, always lower-case, in text and in code (`auth = { git = ..., package = "evocaslab-auth" }`, `use auth::...`); the package name carries the `evocaslab-`
prefix, the key and the import do not. Short for authentication:
the library holds the parts a service needs to know who signs in.

## Audience

Developers of Rust web services who need passwords, a second factor (TOTP, security keys) and login sessions done once
and tested, not rewritten per service.

## Mission

Give every Rust web service the same tested sign-in parts (password hashing and policy, TOTP, WebAuthn keys, pending
logins, sealed secrets), so each service follows the auth-and-security practices without writing them again.

## Vision

A new service adds a second factor and safe passwords by choosing auth's features, not by reading RFCs.

## Values

1. **Safe defaults.** The strict setting is the default; a weaker one needs an explicit parameter.
2. **Tested as a rule.** Each practice it claims is asserted by a test (`tests/practices.rs`).
3. **Leaks nothing.** No secret, hash or code reaches a log or an error message.
4. **Honest versions.** SemVer, a changelog entry per change, a migration line per breaking one; known advisories are
   listed in `SECURITY.md`.

## Tagline

Sign-in parts, tested once.

## Voice

Plain and exact, short sentences, no hype. Name the module, the feature and the behaviour.

| Do | Do not |
| --- | --- |
| "`check` accepts a code one step early or late" | "bank-grade unbreakable security" |
| Write the name lower-case: auth | Write Auth, AUTH or a stylised wordmark |

## Logo rules

- auth has no mark. Where a picture is needed (a docs site header, a social card), use the EvoCASLab mark from
  evocaslab/site `public/brand/` unchanged, with the word "auth" next to it in the body font.
- Do not draw an auth-specific logo in this repo: a new mark is made in the HQ brand kit first and copied here.
