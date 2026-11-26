---
id: B-261110-proptest-for-property-tests
status: idea
requested: 2026-11-10
area: deps
priority: -10
---

# Review `proptest` as a dev-dependency for the property tests

`tests/properties.rs` uses a seeded xorshift generator (no new dependency, per the repo's dependency rule). `proptest`
would add shrinking of failing inputs. Review it with `cargo deny check` and the 7-day cooldown, then port the eight
properties; keep the same property names.
