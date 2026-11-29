---
id: B-261129-auth-mail-content
status: todo
requested: 2026-11-29
request: R-2611291651-18d4
area: product
priority: 5
---

# `auth::mail`: the content of the library's mails and a redacting `LinkUrl`

From [docs/design/email-sending.md](../design/email-sending.md#authmail-in-this-crate). The library's flows (links of
`email_link`, invites, factor and new-device alerts) need mails, but the library stays network-free: it renders the
content, the app sends it through the shared mail crate (HQ `B-261127-mail-crate`).

Scope (pure):

- `MailKind`: `VerifyEmail`, `Reset`, `SignIn`, `Invite`, `FactorChanged`, `NewDevice`.
- `render(kind, &Context) -> Rendered { subject, text, html }`: plain text first, HTML a copy with escaping, one
  action button, subject at most 78 characters, a footer naming the address; the locale is a parameter (English first).
- `LinkUrl`: from the configured public base URL and a token, token in the fragment; `Debug` and `Display` redact it;
  only `expose()` returns the text.
- No new dependency.

## Done when

- A table test renders every kind and checks subject length, both parts present, exactly one link, the token only in
  the fragment, and the `SignIn` mail carrying the code and the "type it on the device where you asked" sentence.
- `tests/practices.rs`: `format!("{:?}")` and `format!("{}")` of a `LinkUrl` and of a `Rendered` never contain the token
  (property test over random tokens).
- README, Vocabulary and a changelog fragment name it.

## Not in scope

Sending, transports, the outbox, provider webhooks (all in the mail crate).
