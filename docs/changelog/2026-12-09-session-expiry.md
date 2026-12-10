# feat/session-expiry

Slice 1 of session expiry for a consumer app's users.

## What changed

- New module `session`: `Policy`, `Times`, `Status`, `Expiry`, `Cutoffs`. A limit is reached at its deadline; a clock
  going backwards expires nothing; a limit of zero or less expires at once.
- Version 0.8.0.

## Not in this slice

Tag and release; adoption in the consumer app.
