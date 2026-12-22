# Decisions

Decisions that are costly to reverse or easy to forget the reason for. One file per decision:
`NNNN-<slug>.md` (next free number), with YAML front matter (`id` equal to the file name, `status`: proposed,
accepted, rejected, deprecated or superseded with `superseded_by`, `date`, `reopen_when`), `# Title`, and the sections
`Context` (what forced a choice), `Considered options` (a table of at least two), `Decision` (what we do),
`Consequences` (what it costs and enables). `dossier check` validates the format.

A decision is never edited away: a later one supersedes it and says so.

- [0001: WebAuthn: `webauthn_rp`, verify-only, behind a feature](0001-webauthn-webauthn-rp.md) (superseded by 0002)
- [0002: WebAuthn: `webauthn-rs-core`, pinned, with our own decoder for stored rows](0002-webauthn-webauthn-rs-core.md)
- [0003: Passkeys on more than one host: a set of relying parties, the RP ID stored per credential](0003-passkeys-on-several-hosts.md)
- [0004: OpenID Connect relying party: `openidconnect` 4 behind the `oidc` feature](0004-oidc-openidconnect.md)
- [0005: What a key list shows: authenticator model by AAGUID, attachment and transports in words](0005-credential-metadata.md)
