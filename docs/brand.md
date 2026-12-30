# Brand book: auth

auth is a shared Rust library of EvoCASLab. Its logo is a generated letter mark in the family colours: it carries the
lab's umbrella brand and writes its name in lower case. Colours and the name live in
[`brand/brand.yaml`](../brand/brand.yaml); no other file defines them.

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

The logo is a generated letter mark: the letters AU on a shield in the family accent colour, and the letter A alone at
small sizes. Nobody drew it: [brandforge](https://github.com/evocaslab/brandforge) makes it, the wordmark, the icons
and the colour tokens in [`brand/generated/`](../brand/generated/) from the `mark:` line of
[`brand/brand.yaml`](../brand/brand.yaml). After a change there, run `brandforge build .` and commit what it wrote.
This needs a brandforge that knows `mark:` (0.4.0 or a build from its main branch).

- The family colours are shared with the sibling libraries; the letters and the shape are auth's own.
- Do not draw another logo by hand in this repo. A drawn mark, if one is ever wanted, is added as a master in
  `brand.yaml` and replaces the generated one.
