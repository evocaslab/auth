# access-cap-last-and

## What changed

The session cap is the last AND in every `access` check. `Rights::allows` and `allows_anywhere` are private; the public
answers are `permits(cap, ..)` and `permits_anywhere(cap, ..)`, and `explain`, `Directory::holders`, the delegation
checks and `may_manage_user` take a `Cap`. Administrators are limited like everyone else. Step 5 of
`docs/design/session-scope-qr-and-roles.md`.

## Tests

New law `access::laws::cap_is_the_last_and` (every cap x direct, group, org, scoped and administrator grants x every
action and place), run by `run_all` and by `tests/access.rs`. No public path skips the cap: the uncapped test is private.

## Skipped

No release.
