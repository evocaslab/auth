# auth

auth is a Rust library with the building blocks for a web login with a mandatory second factor, for apps that bring
their own framework and storage. It is part of [evocaslab](https://github.com/evocaslab) and published as
[`evocaslab-auth`](https://crates.io/crates/evocaslab-auth).

Status: beta. Releases are `0.x`, so a minor version may break the API.

It covers Argon2id passwords, TOTP, opaque tokens, recovery codes, throttling, WebAuthn (passkeys and security keys)
and the policy for adding and removing factors. It has no framework, storage or clock of its own: your app supplies
them.

```bash
cargo add evocaslab-auth --rename auth
```

Where to read on:

- [Usage](https://github.com/evocaslab/auth/blob/main/docs/usage.md): modules, features and examples
- [API reference](https://docs.rs/evocaslab-auth)
- [Changelog](https://github.com/evocaslab/auth/blob/main/CHANGELOG.md), with a **Migration** line on each breaking
  change
- [Security policy](https://github.com/evocaslab/auth/blob/main/SECURITY.md)

License: `MIT OR Apache-2.0`.
