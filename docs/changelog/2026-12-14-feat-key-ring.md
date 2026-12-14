# feat/key-ring

## What changed

New module `key_ring`: a ring of key-encryption keys and its file, data-key wrap, value encryption and the
length-prefixed associated data, extracted from an application's own code with the same stored bytes and file format.
`secret` keeps its stored layout; its AEAD calls and mode check are split into crate-private helpers that both use.
It is separate from `sealed`, which has one master key and a finished `seal` / `open` layout.

## Tests

`tests/key_ring.rs` (a stored value made by the earlier implementation, round trips, wrong key or data, file format,
file mode, never replaced, redacted `Debug`), a zeroize test in the module, one practice in `tests/practices.rs`, one
property in `tests/properties.rs`.

## Skipped

No helper that re-wraps stored data keys after a rotation: the app owns the rows. The staged file name of
`create_file` carries the process id only, so two threads writing the same new path at once can fail one of them.
