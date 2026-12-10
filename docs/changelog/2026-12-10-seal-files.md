# feat/seal-files

## What changed

New module `sealed`: files at rest under a random data key per item, wrapped under a subkey of the master `Key`,
XChaCha20-Poly1305, both bound to a `Context` of the app's ids. New `Error::Context`. `secret` keeps its stored
layout; its AEAD calls moved into crate-private helpers that both modules use.

## Tests

`tests/sealed.rs` (round trip, tampering, truncation, swapped parts, wrong key, label and context, a layout vector
made with libsodium), one practice in `tests/practices.rs`, one property in `tests/properties.rs`.

## Skipped

No helper to re-wrap data keys after a master key rotation, and no streaming or chunked format.
