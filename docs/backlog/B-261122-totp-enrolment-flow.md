---
id: B-261122-totp-enrolment-flow
status: idea
requested: 2026-11-22
request: R-2611220116-c824
area: api
priority: 0
---

# A shared TOTP enrolment flow over a storage trait

Every consumer still writes the same use cases on top of the primitives: start an enrolment (seal a fresh seed, keep it
unconfirmed), confirm it with a first code and issue recovery codes, verify a typed code (TOTP with the replay guard,
else a recovery code spent once). A `totp::Flow` over a small storage trait (load seed, begin, confirm, accept step,
replace and spend recovery digests) would hold that once. First compare the consumers' stores (another app's factor store,
hq-auth, teleporto) so the trait fits all of them.

## Done when

- The trait and the flow exist with in-memory store tests, and at least one consumer uses them.
