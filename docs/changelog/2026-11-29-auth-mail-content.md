# feat/auth-mail-content

Closes `B-261129-auth-mail-content` (from
[docs/design/email-sending.md](../design/email-sending.md#authmail-in-this-crate)).

## What changed

- New module `mail` (pure, no new dependency; the app sends through the shared mail crate):
  - `MailKind`: `VerifyEmail`, `Reset`, `SignIn`, `Invite`, `FactorChanged`, `NewDevice`; `MailKind::purpose()` names
    the link it carries (the two alerts carry a `RevokeAll` "this was not me" link).
  - `render(kind, &Context) -> Result<Rendered>`: plain text first; HTML is the same blocks, escaped, with the link
    as one button; the subject is clipped to 78 characters and holds neither token nor code; names lose control
    characters (no header injection); a footer names the address. `Locale::En` is the only locale so far. A `SignIn`
    mail without its code is `Error::Mail`.
  - `LinkUrl::new(public_base, route, &token)`: https only (`http` for `localhost` and `127.0.0.1`), no query,
    fragment, white space, quote or angle bracket; the token goes in `#token=`. Zeroized on drop; `Debug` and
    `Display` print `#token=<redacted>`; `expose()` gives the text.
  - `Debug` of `Rendered` shows the subject and the body sizes; `Display` the subject.
- `Error::Mail(&'static str)` (the enum is `#[non_exhaustive]`).
- README module table, `src/lib.rs` table, ARCHITECTURE (codemap, context map, Vocabulary "mail"), CHANGELOG.

## Tests

- `tests/policy_tables.rs`: every kind renders a subject of at most 78 characters, both parts, one link and one
  button, the token once and only in the fragment, the footer; the `SignIn` mail has the code and the sentence;
  hostile names are escaped and kept on one line; long names are clipped; the `LinkUrl` acceptance table.
- `tests/practices.rs`: `{:?}` and `{}` of a `LinkUrl`, a `Rendered` and a `Context` never hold the token or the code
  (200 random tokens per kind).
- `tests/properties.rs`: `LinkUrl::new` never panics on random text and keeps the token in the fragment only.
